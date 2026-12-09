use crate::{config::P2pPolicyFlags, proto::common::PeerFeatureFlag};

#[derive(Debug)]
pub struct BackOff {
    backoffs_ms: Vec<u64>,
    current_idx: usize,
}

impl BackOff {
    pub fn new(backoffs_ms: Vec<u64>) -> Self {
        Self {
            backoffs_ms,
            current_idx: 0,
        }
    }

    pub fn next_backoff(&mut self) -> u64 {
        let backoff = self.backoffs_ms[self.current_idx];
        self.current_idx = (self.current_idx + 1).min(self.backoffs_ms.len() - 1);
        backoff
    }

    pub fn rollback(&mut self) {
        let next_idx = self.current_idx.saturating_sub(1);
        if next_idx == 0 && self.backoffs_ms.first() == Some(&0) && self.backoffs_ms.len() > 1 {
            self.current_idx = self.current_idx.min(1);
        } else {
            self.current_idx = next_idx;
        }
    }

    pub async fn sleep_for_next_backoff(&mut self) {
        let backoff = self.next_backoff();
        if backoff > 0 {
            crate::foundation::time::sleep(crate::foundation::time::Duration::from_millis(backoff))
                .await;
        }
    }
}

pub fn should_p2p_with_peer(
    feature_flag: Option<&PeerFeatureFlag>,
    policy: P2pPolicyFlags,
    allow_public_server: bool,
    has_recent_traffic: bool,
) -> bool {
    let base_allowed = feature_flag
        .map(|flag| {
            (allow_public_server || !flag.is_public_server)
                && (!policy.disable_p2p || flag.need_p2p)
                && (!flag.disable_p2p || policy.need_p2p)
        })
        .unwrap_or(!policy.disable_p2p);

    base_allowed
        && (!policy.lazy_p2p
            || has_recent_traffic
            || feature_flag.is_some_and(|flag| flag.need_p2p))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_saturates_and_can_rollback() {
        let mut backoff = BackOff::new(vec![10, 20]);

        assert_eq!(backoff.next_backoff(), 10);
        assert_eq!(backoff.next_backoff(), 20);
        assert_eq!(backoff.next_backoff(), 20);
        backoff.rollback();
        assert_eq!(backoff.next_backoff(), 10);
    }

    #[test]
    fn backoff_rollback_does_not_reenter_zero_delay_slot() {
        let mut backoff = BackOff::new(vec![0, 1000, 2000]);

        assert_eq!(backoff.next_backoff(), 0);
        backoff.rollback();
        assert_eq!(backoff.next_backoff(), 1000);
        backoff.rollback();
        assert_eq!(backoff.next_backoff(), 1000);
        assert_eq!(backoff.next_backoff(), 2000);
        backoff.rollback();
        assert_eq!(backoff.next_backoff(), 1000);
    }

    #[test]
    fn p2p_policy_matrix_handles_lazy_public_server_and_disable_flags() {
        let normal = PeerFeatureFlag::default();
        let need_p2p = PeerFeatureFlag {
            need_p2p: true,
            ..Default::default()
        };
        let public_server = PeerFeatureFlag {
            is_public_server: true,
            ..Default::default()
        };
        let disable_peer = PeerFeatureFlag {
            disable_p2p: true,
            ..Default::default()
        };
        let disable_need_peer = PeerFeatureFlag {
            disable_p2p: true,
            need_p2p: true,
            ..Default::default()
        };
        let policy = |lazy_p2p, disable_p2p, need_p2p| P2pPolicyFlags {
            lazy_p2p,
            disable_p2p,
            need_p2p,
            ..Default::default()
        };

        let cases = [
            // (feature_flag, policy, allow_public_server, has_recent_traffic, expected)
            (
                Some(&normal),
                policy(false, false, false),
                false,
                false,
                true,
            ),
            (
                Some(&normal),
                policy(true, false, false),
                false,
                false,
                false,
            ),
            (Some(&normal), policy(true, false, false), false, true, true),
            (
                Some(&need_p2p),
                policy(true, false, false),
                false,
                false,
                true,
            ),
            (
                Some(&public_server),
                policy(false, false, false),
                false,
                false,
                false,
            ),
            (
                Some(&public_server),
                policy(false, false, false),
                true,
                false,
                true,
            ),
            (None, policy(false, false, false), false, false, true),
            (None, policy(false, true, false), false, false, false),
            (
                Some(&normal),
                policy(false, true, false),
                false,
                false,
                false,
            ),
            (
                Some(&need_p2p),
                policy(false, true, false),
                false,
                false,
                true,
            ),
            (
                Some(&disable_peer),
                policy(false, false, false),
                false,
                false,
                false,
            ),
            (
                Some(&disable_peer),
                policy(false, false, true),
                false,
                false,
                true,
            ),
            (
                Some(&disable_need_peer),
                policy(false, true, true),
                false,
                false,
                true,
            ),
            (
                Some(&disable_need_peer),
                policy(false, true, false),
                false,
                false,
                false,
            ),
        ];

        for (flag, pol, allow_public, recent_traffic, expected) in cases {
            assert_eq!(
                should_p2p_with_peer(flag, pol, allow_public, recent_traffic),
                expected,
                "flag={flag:?} pol={pol:?} allow_public={allow_public} recent_traffic={recent_traffic}"
            );
        }
    }
}
