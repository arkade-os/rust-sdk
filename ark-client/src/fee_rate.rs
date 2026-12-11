use crate::Error;

/// The highest fee rate, in sat/vB, that the client accepts from a [`crate::Blockchain`]
/// provider.
pub const MAX_PROVIDER_FEE_RATE: f64 = 1_000.0;

/// The lowest fee rate, in sat/vB, that the client uses when it takes the fee rate from a
/// [`crate::Blockchain`] provider.
pub const MIN_PROVIDER_FEE_RATE: f64 = 1.0;

/// Bound a fee rate reported by a [`crate::Blockchain`] provider to
/// [`MIN_PROVIDER_FEE_RATE`]..=[`MAX_PROVIDER_FEE_RATE`] sat/vB.
///
/// A buggy or malicious provider must not be able to make the wallet burn its funds in fees, nor
/// build transactions that can never confirm. A rate outside the bounds is clamped and a warning
/// is logged.
///
/// A rate that is not a finite number (NaN or infinite) is refused with an error: the provider is
/// broken, and guessing a rate for it would hide that.
///
/// Fee rates the caller passes explicitly are used as given and do not go through this function.
pub fn clamp_provider_fee_rate(fee_rate: f64) -> Result<f64, Error> {
    if !fee_rate.is_finite() {
        return Err(Error::ad_hoc(format!(
            "provider returned an invalid fee rate: {fee_rate} sat/vB"
        )));
    }

    let clamped = fee_rate.clamp(MIN_PROVIDER_FEE_RATE, MAX_PROVIDER_FEE_RATE);
    if clamped != fee_rate {
        tracing::warn!(
            provider_fee_rate = fee_rate,
            fee_rate = clamped,
            "Provider fee rate out of bounds, clamping"
        );
    }

    Ok(clamped)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_range_is_unchanged() {
        assert_eq!(clamp_provider_fee_rate(1.0).unwrap(), 1.0);
        assert_eq!(clamp_provider_fee_rate(12.5).unwrap(), 12.5);
        assert_eq!(clamp_provider_fee_rate(1_000.0).unwrap(), 1_000.0);
    }

    #[test]
    fn above_cap_is_capped() {
        assert_eq!(clamp_provider_fee_rate(1_000.1).unwrap(), 1_000.0);
        assert_eq!(clamp_provider_fee_rate(1e12).unwrap(), 1_000.0);
    }

    #[test]
    fn below_floor_is_floored() {
        assert_eq!(clamp_provider_fee_rate(0.5).unwrap(), 1.0);
        assert_eq!(clamp_provider_fee_rate(0.0).unwrap(), 1.0);
        assert_eq!(clamp_provider_fee_rate(-0.0).unwrap(), 1.0);
        assert_eq!(clamp_provider_fee_rate(-5.0).unwrap(), 1.0);
    }

    #[test]
    fn non_finite_is_refused() {
        assert!(clamp_provider_fee_rate(f64::NAN).is_err());
        assert!(clamp_provider_fee_rate(f64::INFINITY).is_err());
        assert!(clamp_provider_fee_rate(f64::NEG_INFINITY).is_err());
    }
}
