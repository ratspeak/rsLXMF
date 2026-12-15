//! LXMF stamp work as it happens, for an activity view: message stamps,
//! propagation stamps and peering keys. Process-wide, as the workers are.

use std::sync::{LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::broadcast;

use crate::stamper::{StampControl, StampError};

const CAPACITY: usize = 256;

/// What a stamp is being made for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StampWork {
    /// A recipient stamp on an outbound message.
    Message { message_id: [u8; 32] },
    /// A propagation stamp for a message sent through a propagation node.
    Propagation { transient_id: [u8; 32] },
    /// A peering key for a propagation node peer.
    Peering { peer: [u8; 16] },
}

/// One step of stamp work; `cost` is the target it was ground to.
#[derive(Debug, Clone, Copy, PartialEq)]
#[non_exhaustive]
pub enum LxmfStampEvent {
    Started {
        work: StampWork,
        cost: f64,
    },
    Finished {
        work: StampWork,
        cost: f64,
        value: f64,
        elapsed: Duration,
    },
    Cancelled {
        work: StampWork,
        cost: f64,
        elapsed: Duration,
    },
    TimedOut {
        work: StampWork,
        cost: f64,
        elapsed: Duration,
    },
    Failed {
        work: StampWork,
        cost: f64,
        elapsed: Duration,
    },
}

impl LxmfStampEvent {
    pub fn work(&self) -> StampWork {
        match *self {
            Self::Started { work, .. }
            | Self::Finished { work, .. }
            | Self::Cancelled { work, .. }
            | Self::TimedOut { work, .. }
            | Self::Failed { work, .. } => work,
        }
    }
}

/// The receiver opened with the channel holds events until the first
/// subscriber takes it, so stamp work begun at start-up is not lost.
struct Events {
    tx: broadcast::Sender<LxmfStampEvent>,
    first: Mutex<Option<broadcast::Receiver<LxmfStampEvent>>>,
}

static EVENTS: LazyLock<Events> = LazyLock::new(|| {
    let (tx, first) = broadcast::channel(CAPACITY);
    Events {
        tx,
        first: Mutex::new(Some(first)),
    }
});

/// This process's LXMF stamp events; the first subscriber also gets those
/// made before it, up to 256. A subscriber that falls behind misses the oldest.
pub fn subscribe() -> broadcast::Receiver<LxmfStampEvent> {
    EVENTS
        .first
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take()
        .unwrap_or_else(|| EVENTS.tx.subscribe())
}

fn publish(event: LxmfStampEvent) {
    let _ = EVENTS.tx.send(event);
}

/// [`crate::stamper::generate_stamp`], reported as `work`. Cost 0 needs no
/// search and is not reported.
pub(crate) fn generate_reported(
    work: StampWork,
    material: &[u8],
    cost: f64,
    expand_rounds: usize,
    ctl: &StampControl,
) -> Result<Option<([u8; 32], f64)>, StampError> {
    if cost <= 0.0 {
        return crate::stamper::generate_stamp(material, cost, expand_rounds, ctl);
    }
    publish(LxmfStampEvent::Started { work, cost });
    let started = Instant::now();
    let result = crate::stamper::generate_stamp(material, cost, expand_rounds, ctl);
    let elapsed = started.elapsed();
    publish(match &result {
        Ok(Some((_, value))) => LxmfStampEvent::Finished {
            work,
            cost,
            value: *value,
            elapsed,
        },
        Ok(None)
            if ctl
                .deadline
                .is_some_and(|deadline| Instant::now() >= deadline) =>
        {
            LxmfStampEvent::TimedOut {
                work,
                cost,
                elapsed,
            }
        }
        Ok(None) => LxmfStampEvent::Cancelled {
            work,
            cost,
            elapsed,
        },
        Err(_) => LxmfStampEvent::Failed {
            work,
            cost,
            elapsed,
        },
    });
    result
}

#[cfg(test)]
pub(crate) mod test_support {
    use std::time::{Duration, Instant};

    use tokio::sync::broadcast::{Receiver, error::TryRecvError};

    use super::{LxmfStampEvent, StampWork};

    /// The events for `work` already published.
    pub(crate) fn drain(rx: &mut Receiver<LxmfStampEvent>, work: StampWork) -> Vec<LxmfStampEvent> {
        let mut events = Vec::new();
        loop {
            match rx.try_recv() {
                Ok(event) if event.work() == work => events.push(event),
                Ok(_) | Err(TryRecvError::Lagged(_)) => {}
                Err(_) => return events,
            }
        }
    }

    /// Wait on this thread for the first event for `work` that `matches`.
    pub(crate) fn wait_for(
        rx: &mut Receiver<LxmfStampEvent>,
        work: StampWork,
        matches: impl Fn(&LxmfStampEvent) -> bool,
    ) -> LxmfStampEvent {
        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline {
            match rx.try_recv() {
                Ok(event) if event.work() == work && matches(&event) => return event,
                Ok(_) | Err(TryRecvError::Lagged(_)) => {}
                Err(_) => std::thread::sleep(Duration::from_millis(5)),
            }
        }
        panic!("no matching LXMF stamp event");
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use super::test_support::drain;
    use super::*;

    #[test]
    fn a_found_stamp_reports_started_then_finished() {
        let mut rx = subscribe();
        let work = StampWork::Message {
            message_id: [0x51; 32],
        };
        let (_, value) = generate_reported(work, &[0x51; 32], 4.0, 0, &StampControl::default())
            .unwrap()
            .unwrap();
        let events = drain(&mut rx, work);
        assert_eq!(events[0], LxmfStampEvent::Started { work, cost: 4.0 });
        assert!(matches!(
            events[1],
            LxmfStampEvent::Finished { cost: 4.0, value: v, .. } if v == value
        ));
        assert_eq!(events.len(), 2);
    }

    #[test]
    fn a_stopped_search_reports_cancelled_or_timed_out() {
        let mut rx = subscribe();
        let work = StampWork::Peering { peer: [0x52; 16] };
        let cancelled = StampControl::default();
        cancelled.cancel.store(true, Ordering::Relaxed);
        assert!(
            generate_reported(work, &[0x52; 32], 30.0, 0, &cancelled)
                .unwrap()
                .is_none()
        );
        let timed_out = StampControl {
            deadline: Some(Instant::now()),
            ..StampControl::default()
        };
        assert!(
            generate_reported(work, &[0x52; 32], 30.0, 0, &timed_out)
                .unwrap()
                .is_none()
        );
        let events = drain(&mut rx, work);
        assert!(matches!(
            events[1],
            LxmfStampEvent::Cancelled { cost: 30.0, .. }
        ));
        assert!(matches!(
            events[3],
            LxmfStampEvent::TimedOut { cost: 30.0, .. }
        ));
    }

    #[tokio::test]
    async fn deferred_message_stamps_are_reported() {
        let mut rx = subscribe();
        let message_id = [0x54; 32];
        let (_handle, done) = crate::stamper::spawn_deferred_stamp(message_id, 4.0, 0);
        done.await.unwrap();
        let work = StampWork::Message { message_id };
        super::test_support::wait_for(&mut rx, work, |event| {
            matches!(event, LxmfStampEvent::Finished { cost: 4.0, .. })
        });
    }

    #[test]
    fn peering_keys_are_reported_for_their_peer() {
        let mut rx = subscribe();
        let mut peer = crate::peer::LxmPeer::new([0x55; 16]);
        peer.peering_cost = 4.0;
        assert!(peer.generate_peering_key(&[0x56; 16], &[0x57; 16], &StampControl::default()));
        let events = drain(&mut rx, StampWork::Peering { peer: [0x55; 16] });
        assert!(matches!(
            events[..],
            [
                LxmfStampEvent::Started { .. },
                LxmfStampEvent::Finished { .. }
            ]
        ));
    }

    #[test]
    fn a_cost_without_work_is_not_reported() {
        let mut rx = subscribe();
        let work = StampWork::Propagation {
            transient_id: [0x53; 32],
        };
        generate_reported(work, &[0x53; 32], 0.0, 0, &StampControl::default()).unwrap();
        assert!(drain(&mut rx, work).is_empty());
    }
}
