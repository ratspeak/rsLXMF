//! Stamped link request keys, searched on their own thread so a Link owner's
//! tick never grinds (RNS/Link.py defers stamped keys to a thread).

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};

use rns_link::handshake::EphemeralKeys;
use rns_link::stamp::{LinkRequestStamper, LinkStampError, LinkStampPolicy};
use tokio::sync::oneshot;

type KeySearchOutcome = Result<EphemeralKeys, LinkStampError>;

/// One search for a destination's stamped keys; dropping it stops the grind.
pub(crate) struct LinkKeySearch {
    destination: [u8; 16],
    reply: oneshot::Receiver<KeySearchOutcome>,
    outcome: Option<KeySearchOutcome>,
    cancel: Arc<AtomicBool>,
}

impl Drop for LinkKeySearch {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
    }
}

impl LinkKeySearch {
    fn start(destination: [u8; 16], cost: f64, policy: &LinkStampPolicy) -> Self {
        let cancel = Arc::new(AtomicBool::new(false));
        let mut ctl = policy.control(cost);
        ctl.cancel = cancel.clone();
        let (reply_tx, reply) = oneshot::channel();
        // A failed spawn drops the sender, which reads as a stopped search.
        let _ = std::thread::Builder::new()
            .name("link-request-stamp".into())
            .spawn(move || {
                let _ = reply_tx.send(rns_link::stamp::generate_stamped_ephemeral_keys(
                    &destination,
                    cost,
                    &ctl,
                ));
            });
        tracing::debug!(
            dest = %hex::encode(destination),
            cost,
            "starting link request stamp search"
        );
        Self {
            destination,
            reply,
            outcome: None,
            cancel,
        }
    }

    /// Register `cx` to be woken when the search ends; `true` once it has.
    pub(crate) fn poll_ready(&mut self, cx: &mut Context<'_>) -> bool {
        if self.outcome.is_none()
            && let Poll::Ready(outcome) = Pin::new(&mut self.reply).poll(cx)
        {
            self.outcome = Some(outcome.unwrap_or(Err(LinkStampError::Stopped)));
        }
        self.outcome.is_some()
    }

    /// The search's outcome once it has ended.
    pub(crate) fn poll(&mut self) -> Poll<KeySearchOutcome> {
        if let Some(outcome) = self.outcome.take() {
            return Poll::Ready(outcome);
        }
        match self.reply.try_recv() {
            Ok(outcome) => Poll::Ready(outcome),
            Err(oneshot::error::TryRecvError::Empty) => Poll::Pending,
            Err(oneshot::error::TryRecvError::Closed) => Poll::Ready(Err(LinkStampError::Stopped)),
        }
    }
}

/// Keys for the next Link request to `destination`. `provided` keys win; an
/// unstamped request gets fresh keys at once; a stamped one waits on `search`,
/// started on the first call. A search for another destination is dropped.
pub(crate) fn poll_link_request_keys(
    search: &mut Option<LinkKeySearch>,
    provided: Option<EphemeralKeys>,
    stamper: &LinkRequestStamper,
    destination: [u8; 16],
) -> Poll<KeySearchOutcome> {
    if let Some(keys) = provided {
        *search = None;
        return Poll::Ready(Ok(keys));
    }
    if search
        .as_ref()
        .is_some_and(|search| search.destination != destination)
    {
        *search = None;
    }
    let running = match search {
        Some(running) => running,
        None => {
            let Some(cost) = stamper.request_cost(&destination) else {
                return Poll::Ready(Ok(EphemeralKeys::generate()));
            };
            search.insert(LinkKeySearch::start(destination, cost, &stamper.policy))
        }
    };
    let outcome = std::task::ready!(running.poll());
    *search = None;
    Poll::Ready(outcome)
}

/// Link request fixtures shared by the Link owners' tests.
#[cfg(test)]
pub(crate) mod test_support {
    use super::*;

    /// Unstamped link requests, for tests whose Links open on the first tick.
    pub(crate) fn unstamped_link_requests() -> LinkRequestStamper {
        LinkRequestStamper::without_recall(LinkStampPolicy {
            always_stamp_lrs: false,
            ..LinkStampPolicy::default()
        })
    }

    /// Requests always stamped at `cost`, with the policy's own timeout.
    pub(crate) fn stamped_link_requests(
        cost: f64,
        timeout: std::time::Duration,
    ) -> LinkRequestStamper {
        LinkRequestStamper::without_recall(LinkStampPolicy {
            lr_cost: cost,
            timeout,
            ..LinkStampPolicy::default()
        })
    }

    /// Drain `rx` and return the destination and data of a staged link request.
    pub(crate) fn staged_link_request(
        rx: &mut tokio::sync::mpsc::Receiver<rns_transport::messages::TransportMessage>,
    ) -> Option<([u8; 16], Vec<u8>)> {
        let mut staged = None;
        while let Ok(message) = rx.try_recv() {
            if let rns_transport::messages::TransportMessage::SendLinkRequest { request, .. } =
                message
            {
                staged = Some((
                    request.destination_hash,
                    request.raw[rns_wire::constants::HEADER_MINSIZE..].to_vec(),
                ));
            }
        }
        staged
    }

    /// Call `step` until it yields, failing the test after 30 seconds.
    pub(crate) fn eventually<T>(mut step: impl FnMut() -> Option<T>) -> T {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            if let Some(value) = step() {
                return value;
            }
            assert!(std::time::Instant::now() < deadline, "never happened");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::*;
    use super::*;
    use rns_link::handshake::LinkRequestData;
    use rns_link::mtu_discovery::SignallingData;
    use std::time::Duration;

    fn stamper(cost: f64) -> LinkRequestStamper {
        stamped_link_requests(cost, Duration::from_secs(15))
    }

    fn wait(
        search: &mut Option<LinkKeySearch>,
        stamper: &LinkRequestStamper,
        destination: [u8; 16],
    ) -> KeySearchOutcome {
        eventually(
            || match poll_link_request_keys(search, None, stamper, destination) {
                Poll::Ready(outcome) => Some(outcome),
                Poll::Pending => None,
            },
        )
    }

    #[test]
    fn unstamped_requests_get_keys_without_a_search() {
        let stamper = LinkRequestStamper::without_recall(LinkStampPolicy {
            always_stamp_lrs: false,
            ..LinkStampPolicy::default()
        });
        let mut search = None;
        assert!(poll_link_request_keys(&mut search, None, &stamper, [1; 16]).is_ready());
        assert!(search.is_none());
    }

    #[test]
    fn stamped_keys_are_found_off_the_caller() {
        let destination = [0x5A; 16];
        let stamper = stamper(6.0);
        let mut search = None;
        assert!(poll_link_request_keys(&mut search, None, &stamper, destination).is_pending());
        assert!(search.is_some());
        let keys = wait(&mut search, &stamper, destination).unwrap();
        assert!(search.is_none());
        let request = LinkRequestData::pack(&keys, SignallingData::new(1, 500));
        assert!(rns_link::stamp::link_request_stamp_valid(
            &destination,
            &request,
            6.0
        ));
    }

    #[test]
    fn provided_keys_replace_a_running_search() {
        let stamper = stamper(60.0);
        let mut search = None;
        assert!(poll_link_request_keys(&mut search, None, &stamper, [2; 16]).is_pending());
        let cancel = search.as_ref().unwrap().cancel.clone();
        let provided = EphemeralKeys::generate();
        let expected = provided.x25519_pub.to_bytes();
        let Poll::Ready(Ok(keys)) =
            poll_link_request_keys(&mut search, Some(provided), &stamper, [2; 16])
        else {
            panic!("provided keys are used at once");
        };
        assert_eq!(keys.x25519_pub.to_bytes(), expected);
        assert!(search.is_none());
        assert!(cancel.load(Ordering::Relaxed), "the grind is cancelled");
    }

    #[test]
    fn a_search_for_another_destination_is_cancelled() {
        let stamper = stamper(60.0);
        let mut search = None;
        assert!(poll_link_request_keys(&mut search, None, &stamper, [3; 16]).is_pending());
        let cancel = search.as_ref().unwrap().cancel.clone();
        assert!(poll_link_request_keys(&mut search, None, &stamper, [4; 16]).is_pending());
        assert!(cancel.load(Ordering::Relaxed));
        assert_eq!(search.as_ref().unwrap().destination, [4; 16]);
    }

    #[test]
    fn a_search_past_the_policy_timeout_fails() {
        let stamper = stamped_link_requests(60.0, Duration::from_millis(50));
        let mut search = None;
        assert!(poll_link_request_keys(&mut search, None, &stamper, [5; 16]).is_pending());
        assert_eq!(
            wait(&mut search, &stamper, [5; 16]).err(),
            Some(LinkStampError::Stopped)
        );
    }

    #[test]
    fn the_cancel_flag_stops_a_running_grind() {
        let stamper = stamper(60.0);
        let mut search = LinkKeySearch::start([6; 16], 60.0, &stamper.policy);
        search.cancel.store(true, Ordering::Relaxed);
        let outcome = eventually(|| match search.poll() {
            Poll::Ready(outcome) => Some(outcome),
            Poll::Pending => None,
        });
        assert_eq!(outcome.err(), Some(LinkStampError::Stopped));
    }
}
