//! Arkade Asset V1 packet encoding and decoding.
//!
//! Implements the binary encoding format as specified in the Arkade Asset V1 specification (arkd's
//! `pkg/ark-lib/asset`). The packet is embedded in a Bitcoin transaction via an OP_RETURN output.

use crate::asset::AssetId;
use crate::extension::encode_uvarint;
use crate::Error;
use bitcoin::hashes::Hash;
use bitcoin::Transaction;
use bitcoin::TxOut;
use bitcoin::Txid;

/// TLV type byte for the asset packet.
/// The extension packet type of an asset packet.
pub const ASSET_PACKET_TYPE: u8 = 0x00;

/// Presence byte bits for Group optional fields.
const PRESENCE_ASSET_ID: u8 = 0x01;
const PRESENCE_CONTROL_ASSET: u8 = 0x02;
const PRESENCE_METADATA: u8 = 0x04;

/// Type bytes of an asset reference.
const ASSET_REF_BY_ID: u8 = 0x01;
const ASSET_REF_BY_GROUP: u8 = 0x02;

/// Type bytes of an asset input.
const ASSET_INPUT_LOCAL: u8 = 0x01;
const ASSET_INPUT_INTENT: u8 = 0x02;

/// Type byte of an asset output.
const ASSET_OUTPUT_LOCAL: u8 = 0x01;

/// A complete asset packet containing one or more asset groups.
///
/// This is a transaction output with an `OP_RETURN` script.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Packet {
    pub groups: Vec<AssetGroup>,
}

impl Packet {
    /// Encode this packet into its binary representation.
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        encode_uvarint(&mut buf, self.groups.len() as u64);
        for group in &self.groups {
            group.encode(&mut buf);
        }
        buf
    }

    /// Wrap this packet into an OP_RETURN TxOut with the ARK magic bytes and TLV envelope.
    pub fn to_txout(&self) -> TxOut {
        crate::extension::packet_txout(ASSET_PACKET_TYPE, &self.encode())
    }

    /// Decode a packet from its binary representation: the inverse of [`Packet::encode`].
    ///
    /// This reads the structure only and refuses truncated input, trailing bytes, unknown type
    /// bytes, metadata that is not UTF-8 and lists of more than 1000 entries (arkd's limit). It
    /// does not check the packet's semantics (e.g. that a control asset group index exists, or
    /// that an asset is listed once); callers that rely on those must check them.
    ///
    /// Every entry read consumes input, so the work done is linear in `bytes.len()`. Callers
    /// decoding bytes that do not come from a transaction should bound their length.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut r = Reader(bytes);
        let groups = (0..r.count()?)
            .map(|_| AssetGroup::decode(&mut r))
            .collect::<Result<Vec<_>, _>>()?;
        if !r.0.is_empty() {
            return Err(Error::ad_hoc(format!(
                "asset packet has {} trailing bytes",
                r.0.len()
            )));
        }

        Ok(Self { groups })
    }

    /// Find and decode the asset packet of `tx`, if its extension output carries one.
    pub fn from_tx(tx: &Transaction) -> Result<Option<Self>, Error> {
        crate::extension::find_packet_payload(tx, ASSET_PACKET_TYPE)
            .map_err(Error::ad_hoc)?
            .map(Self::decode)
            .transpose()
    }
}

/// Reference to a control asset.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AssetRef {
    /// Reference an existing asset by its full ID.
    ById(AssetId),
    /// Reference a group in the same transaction by index.
    ByGroup(u16),
}

impl AssetRef {
    fn encode(&self, buf: &mut Vec<u8>) {
        match self {
            AssetRef::ById(asset_id) => {
                buf.push(ASSET_REF_BY_ID);
                asset_id.encode(buf);
            }
            AssetRef::ByGroup(gidx) => {
                buf.push(ASSET_REF_BY_GROUP);
                buf.extend_from_slice(&gidx.to_le_bytes());
            }
        }
    }

    fn decode(r: &mut Reader) -> Result<Self, Error> {
        match r.byte()? {
            ASSET_REF_BY_ID => Ok(AssetRef::ById(r.asset_id()?)),
            ASSET_REF_BY_GROUP => Ok(AssetRef::ByGroup(r.u16()?)),
            t => Err(Error::ad_hoc(format!("unknown asset ref type {t}"))),
        }
    }
}

/// A single asset group within a packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssetGroup {
    /// If `None`, this is a fresh asset issuance. The asset ID will be derived from
    /// `(this_txid, group_index)`.
    pub asset_id: Option<AssetId>,
    /// Control asset reference. Only valid for issuances (when `asset_id` is `None`).
    pub control_asset: Option<AssetRef>,
    /// Metadata key-value pairs attached to the asset group.
    pub metadata: Option<Metadata>,
    /// Asset inputs consumed by this group.
    pub inputs: Vec<AssetInput>,
    /// Asset outputs produced by this group.
    pub outputs: Vec<AssetOutput>,
}

impl AssetGroup {
    fn encode(&self, buf: &mut Vec<u8>) {
        // Compute presence byte
        let mut presence: u8 = 0;
        if self.asset_id.is_some() {
            presence |= PRESENCE_ASSET_ID;
        }
        if self.control_asset.is_some() {
            presence |= PRESENCE_CONTROL_ASSET;
        }
        if self.metadata.is_some() {
            presence |= PRESENCE_METADATA;
        }
        buf.push(presence);

        // Encode optional fields in order
        if let Some(asset_id) = &self.asset_id {
            asset_id.encode(buf);
        }
        if let Some(control_asset) = &self.control_asset {
            control_asset.encode(buf);
        }
        if let Some(metadata) = &self.metadata {
            encode_metadata(buf, metadata);
        }

        // Encode inputs
        encode_uvarint(buf, self.inputs.len() as u64);
        for input in &self.inputs {
            input.encode(buf);
        }

        // Encode outputs
        encode_uvarint(buf, self.outputs.len() as u64);
        for output in &self.outputs {
            output.encode(buf);
        }
    }

    fn decode(r: &mut Reader) -> Result<Self, Error> {
        let presence = r.byte()?;
        let asset_id = (presence & PRESENCE_ASSET_ID != 0)
            .then(|| r.asset_id())
            .transpose()?;
        let control_asset = (presence & PRESENCE_CONTROL_ASSET != 0)
            .then(|| AssetRef::decode(r))
            .transpose()?;
        let metadata = (presence & PRESENCE_METADATA != 0)
            .then(|| decode_metadata(r))
            .transpose()?;
        let inputs = (0..r.count()?)
            .map(|_| AssetInput::decode(r))
            .collect::<Result<Vec<_>, _>>()?;
        let outputs = (0..r.count()?)
            .map(|_| AssetOutput::decode(r))
            .collect::<Result<Vec<_>, _>>()?;

        Ok(Self {
            asset_id,
            control_asset,
            metadata,
            inputs,
            outputs,
        })
    }
}

/// An asset input referencing a transaction input by index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssetInput {
    /// `None` for a local input: an input of the transaction carrying the packet.
    ///
    /// `Some` for an intent input: an input of the transaction with this txid. arkd writes these
    /// in the packets of batch tree leaves, pointing at the intent that registered the outputs.
    pub intent_txid: Option<Txid>,
    /// Index into the inputs of the transaction carrying the packet, or of the intent transaction.
    pub input_index: u16,
    /// Amount of asset from this input.
    pub amount: u64,
}

impl AssetInput {
    fn encode(&self, buf: &mut Vec<u8>) {
        match self.intent_txid {
            None => buf.push(ASSET_INPUT_LOCAL),
            Some(txid) => {
                buf.push(ASSET_INPUT_INTENT);
                encode_txid(buf, &txid);
            }
        }
        buf.extend_from_slice(&self.input_index.to_le_bytes());
        encode_uvarint(buf, self.amount);
    }

    fn decode(r: &mut Reader) -> Result<Self, Error> {
        let intent_txid = match r.byte()? {
            ASSET_INPUT_LOCAL => None,
            ASSET_INPUT_INTENT => Some(r.txid()?),
            t => return Err(Error::ad_hoc(format!("unknown asset input type {t}"))),
        };

        Ok(Self {
            intent_txid,
            input_index: r.u16()?,
            amount: r.uvarint()?,
        })
    }
}

/// A local asset output referencing a transaction output by index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssetOutput {
    /// Index into the transaction's outputs.
    pub output_index: u16,
    /// Amount of asset to this output.
    pub amount: u64,
}

impl AssetOutput {
    fn encode(&self, buf: &mut Vec<u8>) {
        buf.push(ASSET_OUTPUT_LOCAL);
        buf.extend_from_slice(&self.output_index.to_le_bytes());
        encode_uvarint(buf, self.amount);
    }

    fn decode(r: &mut Reader) -> Result<Self, Error> {
        match r.byte()? {
            ASSET_OUTPUT_LOCAL => Ok(Self {
                output_index: r.u16()?,
                amount: r.uvarint()?,
            }),
            t => Err(Error::ad_hoc(format!("unknown asset output type {t}"))),
        }
    }
}

/// Key-value metadata map.
pub type Metadata = Vec<(String, String)>;

/// Encode a metadata map: count, then for each entry: key_len + key + value_len + value.
fn encode_metadata(buf: &mut Vec<u8>, metadata: &[(String, String)]) {
    encode_uvarint(buf, metadata.len() as u64);
    for (key, value) in metadata {
        encode_uvarint(buf, key.len() as u64);
        buf.extend_from_slice(key.as_bytes());
        encode_uvarint(buf, value.len() as u64);
        buf.extend_from_slice(value.as_bytes());
    }
}

fn decode_metadata(r: &mut Reader) -> Result<Metadata, Error> {
    (0..r.count()?)
        .map(|_| Ok((r.string()?, r.string()?)))
        .collect()
}

/// Encode a txid in its canonical display byte order, as arkd does.
fn encode_txid(buf: &mut Vec<u8>, txid: &Txid) {
    let mut bytes = txid.to_byte_array();
    bytes.reverse();
    buf.extend_from_slice(&bytes);
}

/// The most entries arkd accepts in any list of an asset packet.
const MAX_LIST_COUNT: u64 = 1000;

/// Reads a packet front to back.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if self.0.len() < n {
            return Err(Error::ad_hoc("truncated asset packet"));
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }

    fn byte(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, Error> {
        let bytes = self.take(2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    /// A uvarint, as Go's `binary.ReadUvarint` reads it.
    fn uvarint(&mut self) -> Result<u64, Error> {
        let mut value = 0_u64;
        for i in 0..10 {
            let byte = self.byte()?;
            // The tenth byte holds the 64th bit only.
            if i == 9 && byte > 1 {
                break;
            }
            value |= u64::from(byte & 0x7f) << (7 * i);
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err(Error::ad_hoc("asset packet varint overflows a u64"))
    }

    /// The length of a list, at most [`MAX_LIST_COUNT`] as arkd allows.
    fn count(&mut self) -> Result<u64, Error> {
        let count = self.uvarint()?;
        if count > MAX_LIST_COUNT {
            return Err(Error::ad_hoc(format!(
                "asset packet list has {count} entries, at most {MAX_LIST_COUNT} allowed"
            )));
        }
        Ok(count)
    }

    /// A txid in its canonical display byte order.
    fn txid(&mut self) -> Result<Txid, Error> {
        let mut bytes = [0_u8; 32];
        bytes.copy_from_slice(self.take(32)?);
        bytes.reverse();
        Ok(Txid::from_byte_array(bytes))
    }

    fn asset_id(&mut self) -> Result<AssetId, Error> {
        Ok(AssetId {
            txid: self.txid()?,
            group_index: self.u16()?,
        })
    }

    /// A length-prefixed UTF-8 string.
    fn string(&mut self) -> Result<String, Error> {
        let len = usize::try_from(self.uvarint()?)
            .map_err(|_| Error::ad_hoc("asset packet string length overflows"))?;
        String::from_utf8(self.take(len)?.to_vec())
            .map_err(|_| Error::ad_hoc("asset packet metadata is not UTF-8"))
    }
}

/// Helper to add an asset packet as an OP_RETURN output to an existing PSBT.
///
/// The P2A (anchor) output must remain the last output. This function inserts
/// the asset packet output before it.
pub fn add_asset_packet_to_psbt(psbt: &mut bitcoin::Psbt, packet: &Packet) -> Result<(), Error> {
    if packet.groups.is_empty() {
        return Err(Error::ad_hoc(
            "asset packet must contain at least one group",
        ));
    }

    crate::extension::add_packet_to_psbt(psbt, ASSET_PACKET_TYPE, &packet.encode())
        .map_err(Error::ad_hoc)?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::hex::DisplayHex;
    use bitcoin::hex::FromHex;

    #[test]
    fn test_encode_uvarint() {
        let mut buf = Vec::new();
        encode_uvarint(&mut buf, 0);
        assert_eq!(buf, vec![0x00]);

        buf.clear();
        encode_uvarint(&mut buf, 127);
        assert_eq!(buf, vec![0x7f]);

        buf.clear();
        encode_uvarint(&mut buf, 128);
        assert_eq!(buf, vec![0x80, 0x01]);

        buf.clear();
        encode_uvarint(&mut buf, 300);
        assert_eq!(buf, vec![0xac, 0x02]);
    }

    #[test]
    fn test_fresh_issuance_no_control() {
        // Fresh asset, no control, 1000 units to output 0
        let packet = Packet {
            groups: vec![AssetGroup {
                asset_id: None,
                control_asset: None,
                metadata: None,
                inputs: vec![],
                outputs: vec![AssetOutput {
                    output_index: 0,
                    amount: 1000,
                }],
            }],
        };

        let encoded = packet.encode();
        // Should start with group count = 1
        assert_eq!(encoded[0], 0x01);
        // Presence byte = 0 (no asset_id, no control_asset, no metadata)
        assert_eq!(encoded[1], 0x00);
        // Input count = 0
        assert_eq!(encoded[2], 0x00);
        // Output count = 1
        assert_eq!(encoded[3], 0x01);
    }

    #[test]
    fn test_fresh_issuance_with_control_by_group() {
        // Control asset group + issued asset group referencing it
        let packet = Packet {
            groups: vec![
                // Group 0: control asset (fresh, no control ref)
                AssetGroup {
                    asset_id: None,
                    control_asset: None,
                    metadata: None,
                    inputs: vec![],
                    outputs: vec![AssetOutput {
                        output_index: 0,
                        amount: 1,
                    }],
                },
                // Group 1: issued asset referencing group 0 as control
                AssetGroup {
                    asset_id: None,
                    control_asset: Some(AssetRef::ByGroup(0)),
                    metadata: None,
                    inputs: vec![],
                    outputs: vec![AssetOutput {
                        output_index: 0,
                        amount: 1000,
                    }],
                },
            ],
        };

        let encoded = packet.encode();
        // Group count = 2
        assert_eq!(encoded[0], 0x02);
    }

    #[test]
    fn test_to_txout() {
        let packet = Packet {
            groups: vec![AssetGroup {
                asset_id: None,
                control_asset: None,
                metadata: None,
                inputs: vec![],
                outputs: vec![AssetOutput {
                    output_index: 0,
                    amount: 100,
                }],
            }],
        };

        let txout = packet.to_txout();
        assert_eq!(txout.value, bitcoin::Amount::ZERO);

        // Script should start with OP_RETURN (0x6a)
        let script_bytes = txout.script_pubkey.as_bytes();
        assert_eq!(script_bytes[0], 0x6a);

        // After push byte, should have ARK magic
        // push_len byte, then 0x41 0x52 0x4b
        let data_start = 2; // 0x6a + push_len
        assert_eq!(
            &script_bytes[data_start..data_start + 3],
            &crate::extension::MAGIC_BYTES
        );
    }

    fn usd() -> AssetId {
        AssetId {
            txid: "58534acb681218c0fda8f6b6ae3b4cb5d8897e7c5fcba5792621c368b3db479c"
                .parse()
                .unwrap(),
            group_index: 1,
        }
    }

    /// A packet using every field and type of the format.
    fn full_packet() -> Packet {
        Packet {
            groups: vec![
                AssetGroup {
                    asset_id: Some(usd()),
                    control_asset: None,
                    metadata: None,
                    inputs: vec![
                        AssetInput {
                            intent_txid: None,
                            input_index: 1,
                            amount: 500,
                        },
                        AssetInput {
                            intent_txid: Some(
                                "09aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                                    .parse()
                                    .unwrap(),
                            ),
                            input_index: 0x0102,
                            amount: u64::MAX,
                        },
                    ],
                    outputs: vec![
                        AssetOutput {
                            output_index: 0,
                            amount: 300,
                        },
                        AssetOutput {
                            output_index: 0xffff,
                            amount: 1 << 40,
                        },
                    ],
                },
                AssetGroup {
                    asset_id: None,
                    control_asset: Some(AssetRef::ById(usd())),
                    metadata: Some(vec![("ticker".into(), "X".into()), ("".into(), "€".into())]),
                    inputs: vec![],
                    outputs: vec![AssetOutput {
                        output_index: 1,
                        amount: 7,
                    }],
                },
                AssetGroup {
                    asset_id: None,
                    control_asset: Some(AssetRef::ByGroup(1)),
                    metadata: Some(vec![]),
                    inputs: vec![],
                    outputs: vec![],
                },
            ],
        }
    }

    #[test]
    fn decode_is_the_inverse_of_encode() {
        let packet = full_packet();
        let bytes = packet.encode();

        assert_eq!(Packet::decode(&bytes).unwrap(), packet);
        assert_eq!(Packet::decode(&bytes).unwrap().encode(), bytes);

        let empty = Packet { groups: vec![] };
        assert_eq!(Packet::decode(&empty.encode()).unwrap(), empty);
    }

    /// arkd's `pkg/ark-lib/asset/testdata/packet_fixtures.json`, `valid.newPacket` and
    /// `valid.leafTxPacket`: an issuance, and the same packet as arkd rewrites it for a batch
    /// tree leaf, with every input replaced by an intent input.
    #[test]
    fn decodes_arkd_fixtures() {
        let issuance = "040602030001067469636b657204544553540001010100640602030001067469636b65720554455354320001010100ac020602030001067469636b65720554455354330001010000b4100402067469636b657205544553543304646573630d636f6e74726f6c5f6173736574000101020001";
        let leaf = "040602030001067469636b65720454455354010209aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa00000001010100640602030001067469636b6572055445535432010209aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa00000001010100ac020602030001067469636b6572055445535433010209aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa00000001010000b4100402067469636b657205544553543304646573630d636f6e74726f6c5f6173736574010209aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa0000000101020001";
        let intent_txid: Txid = "09aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            .parse()
            .unwrap();
        let group = |ticker: &str, vout: u16, amount: u64, inputs: Vec<AssetInput>| AssetGroup {
            asset_id: None,
            control_asset: Some(AssetRef::ByGroup(3)),
            metadata: Some(vec![("ticker".into(), ticker.into())]),
            inputs,
            outputs: vec![AssetOutput {
                output_index: vout,
                amount,
            }],
        };
        let control = |inputs: Vec<AssetInput>| AssetGroup {
            asset_id: None,
            control_asset: None,
            metadata: Some(vec![
                ("ticker".into(), "TEST3".into()),
                ("desc".into(), "control_asset".into()),
            ]),
            inputs,
            outputs: vec![AssetOutput {
                output_index: 2,
                amount: 1,
            }],
        };
        let packet = |inputs: Vec<AssetInput>| Packet {
            groups: vec![
                group("TEST", 1, 100, inputs.clone()),
                group("TEST2", 1, 300, inputs.clone()),
                group("TEST3", 0, 2100, inputs.clone()),
                control(inputs),
            ],
        };

        let decoded = Packet::decode(&Vec::from_hex(issuance).unwrap()).unwrap();
        assert_eq!(decoded, packet(vec![]));
        assert_eq!(decoded.encode().to_lower_hex_string(), issuance);

        let decoded = Packet::decode(&Vec::from_hex(leaf).unwrap()).unwrap();
        assert_eq!(
            decoded,
            packet(vec![AssetInput {
                intent_txid: Some(intent_txid),
                input_index: 0,
                amount: 0,
            }])
        );
        assert_eq!(decoded.encode().to_lower_hex_string(), leaf);

        // `issuance of self-controlled asset`
        let decoded =
            Packet::decode(&Vec::from_hex("01020200000001010000c0de810a").unwrap()).unwrap();
        assert_eq!(
            decoded,
            Packet {
                groups: vec![AssetGroup {
                    asset_id: None,
                    control_asset: Some(AssetRef::ByGroup(0)),
                    metadata: None,
                    inputs: vec![],
                    outputs: vec![AssetOutput {
                        output_index: 0,
                        amount: 21_000_000,
                    }],
                }],
            }
        );
    }

    #[test]
    fn finds_the_packet_of_a_transaction() {
        let packet = full_packet();
        let mut tx = Transaction {
            version: bitcoin::transaction::Version::non_standard(3),
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![],
            output: vec![TxOut {
                value: bitcoin::Amount::from_sat(1_000),
                script_pubkey: bitcoin::ScriptBuf::new(),
            }],
        };
        assert_eq!(Packet::from_tx(&tx).unwrap(), None);

        tx.output.push(packet.to_txout());
        assert_eq!(Packet::from_tx(&tx).unwrap(), Some(packet));

        // An extension output carrying a corrupt asset packet: an input of unknown type.
        tx.output.pop();
        tx.output.push(crate::extension::packet_txout(
            ASSET_PACKET_TYPE,
            &Vec::from_hex("01000103000000").unwrap(),
        ));
        assert!(Packet::from_tx(&tx).is_err());
    }

    #[test]
    fn refuses_malformed_packets() {
        let bytes = full_packet().encode();
        for len in 0..bytes.len() {
            assert!(
                Packet::decode(&bytes[..len]).is_err(),
                "a packet truncated to {len} bytes decodes"
            );
        }

        let mut trailing = bytes;
        trailing.push(0);
        assert!(Packet::decode(&trailing).is_err());

        for hex in [
            // Asset ref of unknown type.
            "010203",
            // Input of unknown type.
            "01000103000000",
            // Output of unknown type.
            "0100000102000000",
            // Metadata that is not UTF-8.
            "0104010001ff0000",
            // A group count overflowing a u64.
            "ffffffffffffffffff02",
            // A group count above arkd's limit of 1000.
            "e907",
            // An input count above arkd's limit of 1000.
            "0100e907",
        ] {
            assert!(
                Packet::decode(&Vec::from_hex(hex).unwrap()).is_err(),
                "{hex} decodes"
            );
        }
    }

    #[test]
    fn test_asset_id_display_matches_from_str_format() {
        let asset_id = AssetId {
            txid: "58534acb681218c0fda8f6b6ae3b4cb5d8897e7c5fcba5792621c368b3db479c"
                .parse()
                .unwrap(),
            group_index: 0,
        };

        let encoded = asset_id.to_string();
        assert_eq!(
            encoded,
            "58534acb681218c0fda8f6b6ae3b4cb5d8897e7c5fcba5792621c368b3db479c0000"
        );
        assert_eq!(encoded.parse::<AssetId>().unwrap(), asset_id);
    }

    #[test]
    fn test_asset_id_display_matches_from_str_format_for_non_zero_group() {
        let asset_id = AssetId {
            txid: "58534acb681218c0fda8f6b6ae3b4cb5d8897e7c5fcba5792621c368b3db479c"
                .parse()
                .unwrap(),
            group_index: 1,
        };

        let encoded = asset_id.to_string();
        assert_eq!(
            encoded,
            "58534acb681218c0fda8f6b6ae3b4cb5d8897e7c5fcba5792621c368b3db479c0100"
        );
        assert_eq!(encoded.parse::<AssetId>().unwrap(), asset_id);
    }

    #[test]
    fn test_asset_id_binary_encoding_uses_txid_display_byte_order() {
        let asset_id = AssetId {
            txid: "58534acb681218c0fda8f6b6ae3b4cb5d8897e7c5fcba5792621c368b3db479c"
                .parse()
                .unwrap(),
            group_index: 1,
        };

        let mut buf = Vec::new();
        asset_id.encode(&mut buf);

        assert_eq!(
            buf.to_lower_hex_string(),
            "58534acb681218c0fda8f6b6ae3b4cb5d8897e7c5fcba5792621c368b3db479c0100"
        );
    }
}
