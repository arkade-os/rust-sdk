//! Arkade Asset V1 packet encoding.
//!
//! Implements the binary encoding format as specified in the Arkade Asset V1 specification.
//! The packet is embedded in a Bitcoin transaction via an OP_RETURN output.

use crate::asset::AssetId;
use crate::Error;
use bitcoin::TxOut;

/// TLV type byte for the asset packet.
const ASSET_PACKET_TYPE: u8 = 0x00;

/// Presence byte bits for Group optional fields.
const PRESENCE_ASSET_ID: u8 = 0x01;
const PRESENCE_CONTROL_ASSET: u8 = 0x02;
const PRESENCE_METADATA: u8 = 0x04;

/// A complete asset packet containing one or more asset groups.
///
/// This is a transaction output with an `OP_RETURN` script.
#[derive(Clone, Debug)]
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
}

/// Reference to a control asset.
#[derive(Clone, Debug)]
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
                buf.push(0x01); // BY_ID
                asset_id.encode(buf);
            }
            AssetRef::ByGroup(gidx) => {
                buf.push(0x02); // BY_GROUP
                buf.extend_from_slice(&gidx.to_le_bytes());
            }
        }
    }
}

/// A single asset group within a packet.
#[derive(Clone, Debug)]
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
}

/// A local asset input referencing a transaction input by index.
#[derive(Clone, Debug)]
pub struct AssetInput {
    /// Index into the transaction's inputs.
    pub input_index: u16,
    /// Amount of asset from this input.
    pub amount: u64,
}

impl AssetInput {
    fn encode(&self, buf: &mut Vec<u8>) {
        buf.push(0x01); // LOCAL
        buf.extend_from_slice(&self.input_index.to_le_bytes());
        encode_uvarint(buf, self.amount);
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
        buf.push(0x01); // LOCAL
        buf.extend_from_slice(&self.output_index.to_le_bytes());
        encode_uvarint(buf, self.amount);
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

/// An asset group as read back from an encoded packet.
///
/// Decoding keeps what says where an asset goes (its ID, inputs and outputs) and skips the control
/// asset and metadata, which only matter when issuing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedAssetGroup {
    /// `None` for a fresh issuance.
    pub asset_id: Option<AssetId>,
    pub inputs: Vec<DecodedAssetInput>,
    pub outputs: Vec<AssetOutput>,
}

/// An asset input as read back from an encoded packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecodedAssetInput {
    /// The asset comes from input `input_index` of the same transaction.
    Local { input_index: u16, amount: u64 },
    /// The asset comes from the inputs of the intent `txid`. arkd writes these in batch leaves.
    Intent {
        txid: bitcoin::Txid,
        input_index: u16,
        amount: u64,
    },
}

/// Find and decode the asset packet carried by `tx`, if any.
pub fn find_asset_packet(
    tx: &bitcoin::Transaction,
) -> Result<Option<Vec<DecodedAssetGroup>>, Error> {
    let payload =
        crate::extension::find_packet_payload(tx, ASSET_PACKET_TYPE).map_err(Error::ad_hoc)?;

    payload.map(decode_packet).transpose()
}

/// Decode the payload of an asset packet, as produced by [`Packet::encode`].
pub fn decode_packet(payload: &[u8]) -> Result<Vec<DecodedAssetGroup>, Error> {
    let mut reader = Reader {
        data: payload,
        offset: 0,
    };

    let group_count = reader.count()?;
    let mut groups = Vec::new();
    for _ in 0..group_count {
        groups.push(reader.group()?);
    }

    if reader.offset != payload.len() {
        return Err(Error::ad_hoc(format!(
            "asset packet has {} trailing bytes",
            payload.len() - reader.offset
        )));
    }

    Ok(groups)
}

/// The most entries arkd accepts in any list of an asset packet.
const MAX_LIST_COUNT: u64 = 1000;

struct Reader<'a> {
    data: &'a [u8],
    offset: usize,
}

impl Reader<'_> {
    fn bytes(&mut self, len: usize) -> Result<&[u8], Error> {
        let end = self
            .offset
            .checked_add(len)
            .filter(|end| *end <= self.data.len())
            .ok_or_else(|| Error::ad_hoc("truncated asset packet"))?;
        let bytes = &self.data[self.offset..end];
        self.offset = end;
        Ok(bytes)
    }

    fn byte(&mut self) -> Result<u8, Error> {
        Ok(self.bytes(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, Error> {
        let bytes = self.bytes(2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn uvarint(&mut self) -> Result<u64, Error> {
        let mut value = 0_u64;
        for shift in (0..64).step_by(7) {
            let byte = self.byte()?;
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err(Error::ad_hoc("asset packet varint overflows"))
    }

    fn count(&mut self) -> Result<u64, Error> {
        let count = self.uvarint()?;
        if count > MAX_LIST_COUNT {
            return Err(Error::ad_hoc(format!(
                "asset packet list has {count} entries, at most {MAX_LIST_COUNT} allowed"
            )));
        }
        Ok(count)
    }

    fn var_bytes(&mut self) -> Result<&[u8], Error> {
        let len = usize::try_from(self.uvarint()?)
            .map_err(|_| Error::ad_hoc("asset packet length overflows"))?;
        self.bytes(len)
    }

    /// A txid in its canonical display byte order, as [`AssetId::encode`] writes it.
    fn txid(&mut self) -> Result<bitcoin::Txid, Error> {
        use bitcoin::hashes::Hash;

        let mut bytes: [u8; 32] = self
            .bytes(32)?
            .try_into()
            .map_err(|_| Error::ad_hoc("truncated asset packet txid"))?;
        bytes.reverse();
        Ok(bitcoin::Txid::from_byte_array(bytes))
    }

    fn asset_id(&mut self) -> Result<AssetId, Error> {
        let txid = self.txid()?;
        let group_index = self.u16()?;
        Ok(AssetId { txid, group_index })
    }

    fn group(&mut self) -> Result<DecodedAssetGroup, Error> {
        let presence = self.byte()?;

        let asset_id = if presence & PRESENCE_ASSET_ID != 0 {
            Some(self.asset_id()?)
        } else {
            None
        };

        if presence & PRESENCE_CONTROL_ASSET != 0 {
            match self.byte()? {
                0x01 => {
                    self.asset_id()?;
                }
                0x02 => {
                    self.u16()?;
                }
                other => {
                    return Err(Error::ad_hoc(format!(
                        "unknown asset reference type {other}"
                    )))
                }
            }
        }

        if presence & PRESENCE_METADATA != 0 {
            for _ in 0..self.count()? {
                self.var_bytes()?;
                self.var_bytes()?;
            }
        }

        let mut inputs = Vec::new();
        for _ in 0..self.count()? {
            let input = match self.byte()? {
                0x01 => DecodedAssetInput::Local {
                    input_index: self.u16()?,
                    amount: self.uvarint()?,
                },
                0x02 => DecodedAssetInput::Intent {
                    txid: self.txid()?,
                    input_index: self.u16()?,
                    amount: self.uvarint()?,
                },
                other => return Err(Error::ad_hoc(format!("unknown asset input type {other}"))),
            };
            inputs.push(input);
        }

        let mut outputs = Vec::new();
        for _ in 0..self.count()? {
            match self.byte()? {
                0x01 => outputs.push(AssetOutput {
                    output_index: self.u16()?,
                    amount: self.uvarint()?,
                }),
                other => return Err(Error::ad_hoc(format!("unknown asset output type {other}"))),
            }
        }

        Ok(DecodedAssetGroup {
            asset_id,
            inputs,
            outputs,
        })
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

/// Encode a uvarint (LEB128 unsigned variable-length integer).
///
/// This matches Go's `binary.PutUvarint` / protobuf unsigned varint encoding.
fn encode_uvarint(buf: &mut Vec<u8>, mut value: u64) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        buf.push(byte);
        if value == 0 {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::hex::DisplayHex;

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

    #[test]
    fn decode_round_trips_encode() {
        let asset_id = AssetId {
            txid: "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b"
                .parse()
                .unwrap(),
            group_index: 3,
        };
        let packet = Packet {
            groups: vec![
                AssetGroup {
                    asset_id: Some(asset_id),
                    control_asset: None,
                    metadata: None,
                    inputs: vec![AssetInput {
                        input_index: 1,
                        amount: 500,
                    }],
                    outputs: vec![
                        AssetOutput {
                            output_index: 0,
                            amount: 300,
                        },
                        AssetOutput {
                            output_index: 2,
                            amount: 200,
                        },
                    ],
                },
                AssetGroup {
                    asset_id: None,
                    control_asset: Some(AssetRef::ById(asset_id)),
                    metadata: Some(vec![("name".to_string(), "coin".to_string())]),
                    inputs: vec![],
                    outputs: vec![AssetOutput {
                        output_index: 1,
                        amount: 1_000_000,
                    }],
                },
            ],
        };

        let tx = bitcoin::Transaction {
            version: bitcoin::transaction::Version(3),
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![],
            output: vec![packet.to_txout()],
        };

        let decoded = find_asset_packet(&tx).unwrap().unwrap();

        assert_eq!(
            decoded,
            vec![
                DecodedAssetGroup {
                    asset_id: Some(asset_id),
                    inputs: vec![DecodedAssetInput::Local {
                        input_index: 1,
                        amount: 500,
                    }],
                    outputs: vec![
                        AssetOutput {
                            output_index: 0,
                            amount: 300,
                        },
                        AssetOutput {
                            output_index: 2,
                            amount: 200,
                        },
                    ],
                },
                DecodedAssetGroup {
                    asset_id: None,
                    inputs: vec![],
                    outputs: vec![AssetOutput {
                        output_index: 1,
                        amount: 1_000_000,
                    }],
                },
            ]
        );
    }

    #[test]
    fn decodes_intent_input() {
        let txid: bitcoin::Txid =
            "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b"
                .parse()
                .unwrap();

        // One group without ID, one intent input, no outputs.
        let mut payload = vec![0x01, 0x00, 0x01, 0x02];
        let mut txid_bytes = bitcoin::hashes::Hash::to_byte_array(txid);
        txid_bytes.reverse();
        payload.extend_from_slice(&txid_bytes);
        payload.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);

        let decoded = decode_packet(&payload).unwrap();

        assert_eq!(
            decoded[0].inputs,
            vec![DecodedAssetInput::Intent {
                txid,
                input_index: 0,
                amount: 0,
            }]
        );
    }

    #[test]
    fn rejects_truncated_packet() {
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
        let encoded = packet.encode();

        assert!(decode_packet(&encoded[..encoded.len() - 1]).is_err());
        assert!(decode_packet(&[encoded.as_slice(), &[0x00]].concat()).is_err());
    }
}
