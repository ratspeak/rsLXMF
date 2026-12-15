//! Stamper for Reticulum interface discovery.
//!
//! Upstream's discovery stamper is `RNS.Stamps` (Discovery.py);
//! [`LxmfDiscoveryStamper`] delegates to
//! `rns_transport::discovery::RnsDiscoveryStamper` for callers that install it.
use rns_transport::discovery::DiscoveryStamper;

/// Discovery stamper; delegates to
/// [`rns_transport::discovery::RnsDiscoveryStamper`], which has no attempt cap.
#[derive(Debug, Clone, Default)]
pub struct LxmfDiscoveryStamper {
    _private: (),
}

impl LxmfDiscoveryStamper {
    /// Discovery generation has no attempt cap upstream; the argument is ignored.
    #[deprecated(note = "discovery stamp generation has no attempt cap; use `default()`")]
    pub fn with_max_iterations(_max_iterations: u64) -> Self {
        Self::default()
    }
}

impl DiscoveryStamper for LxmfDiscoveryStamper {
    fn generate(
        &self,
        infohash: &[u8; 32],
        target_value: f64,
        ctl: &rns_identity::stamps::StampControl,
    ) -> Option<Vec<u8>> {
        rns_transport::discovery::RnsDiscoveryStamper.generate(infohash, target_value, ctl)
    }

    fn value(&self, infohash: &[u8; 32], stamp: &[u8]) -> f64 {
        rns_transport::discovery::RnsDiscoveryStamper.value(infohash, stamp)
    }

    fn valid(&self, infohash: &[u8; 32], stamp: &[u8], required_value: f64) -> bool {
        rns_transport::discovery::RnsDiscoveryStamper.valid(infohash, stamp, required_value)
    }

    fn validate(&self, infohash: &[u8; 32], stamp: &[u8], required_value: f64) -> Option<f64> {
        rns_transport::discovery::RnsDiscoveryStamper.validate(infohash, stamp, required_value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rns_crypto::sha::sha256;
    use rns_identity::stamps::StampControl;
    use std::sync::atomic::Ordering;

    fn mk_infohash(seed: &[u8]) -> [u8; 32] {
        sha256(seed)
    }

    #[test]
    fn cost_zero_returns_a_random_stamp_valid_at_zero() {
        let infohash = mk_infohash(b"cost-zero");
        let ctl = StampControl::default();
        let a = LxmfDiscoveryStamper::default()
            .generate(&infohash, 0.0, &ctl)
            .unwrap();
        let b = LxmfDiscoveryStamper::default()
            .generate(&infohash, 0.0, &ctl)
            .unwrap();
        assert_eq!(a.len(), 32);
        assert_ne!(a, b);
        assert!(LxmfDiscoveryStamper::default().valid(&infohash, &a, 0.0));
    }

    #[test]
    fn generated_stamp_value_meets_fractional_target() {
        let infohash = mk_infohash(b"value-check");
        let stamp = LxmfDiscoveryStamper::default()
            .generate(&infohash, 6.5, &StampControl::default())
            .unwrap();
        let value = LxmfDiscoveryStamper::default().value(&infohash, &stamp);
        assert!(value >= 6.5, "value {value}");
        assert!(LxmfDiscoveryStamper::default().valid(&infohash, &stamp, 6.5));
    }

    #[test]
    fn invalid_and_short_stamps_are_rejected() {
        let infohash = mk_infohash(b"invalid");
        assert!(!LxmfDiscoveryStamper::default().valid(&infohash, &[0xFF; 32], 32.0));
        assert!(LxmfDiscoveryStamper::default().value(&infohash, &[0u8; 16]) < 8.0);
        assert!(!LxmfDiscoveryStamper::default().valid(&infohash, &[0xFF; 16], 8.0));
    }

    #[test]
    fn cancelled_generation_returns_none() {
        let ctl = StampControl::default();
        ctl.cancel.store(true, Ordering::Relaxed);
        #[allow(deprecated)]
        let stamper = LxmfDiscoveryStamper::with_max_iterations(10);
        assert!(
            stamper
                .generate(&mk_infohash(b"unreachable"), 64.0, &ctl)
                .is_none()
        );
    }

    #[test]
    fn non_expanded_stamps_validate_with_their_own_value() {
        let infohash = mk_infohash(b"non-expanded");
        let (stamp, value) =
            rns_identity::stamps::generate_stamp(&infohash, 6.0, 0, 32, &StampControl::default())
                .unwrap()
                .unwrap();
        let stamper = LxmfDiscoveryStamper::default();
        assert_eq!(stamper.validate(&infohash, &stamp, 6.0), Some(value));
        assert!(stamper.valid(&infohash, &stamp, 6.0));
    }
}
