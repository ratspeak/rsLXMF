//! The Link to the outbound propagation node, shared by Offline Inbox
//! downloads and propagated deposits, as Python's `outbound_propagation_link`.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use rns_runtime::link_session::{
    LinkSession, LinkSessionEvent, LinkSessionHandle, LinkSessionResourceDirection,
};
use tokio::sync::mpsc;

/// A packet the node sent on its Link, such as deposit signalling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PropagationLinkPacket {
    pub link_id: [u8; 16],
    pub data: Vec<u8>,
}

/// One open Link to a propagation node. Its events are drained so the session
/// actor never stalls; Resources the node advertises outside a response are
/// ignored, as on Python's initiator Links. Dropped while open, it closes.
pub(crate) struct NodeLink {
    pub(crate) node: [u8; 16],
    pub(crate) handle: LinkSessionHandle,
    closed: AtomicBool,
    /// Advertised size of the latest inbound Resource, for the transfer status.
    pub(crate) inbound_size: AtomicUsize,
}

impl NodeLink {
    pub(crate) fn is_open(&self) -> bool {
        !self.closed.load(Ordering::Acquire)
    }

    pub(crate) fn link_id(&self) -> [u8; 16] {
        self.handle.link_id()
    }

    /// `link.teardown()`; the close is queued on the current runtime.
    pub(crate) fn close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel)
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let handle = self.handle.clone();
            runtime.spawn(async move { handle.close().await });
        }
    }
}

impl Drop for NodeLink {
    fn drop(&mut self) {
        self.close();
    }
}

#[derive(Default)]
struct Inner {
    current: Mutex<Option<Arc<NodeLink>>>,
    opening: tokio::sync::Mutex<()>,
    subscribers: Mutex<Vec<mpsc::UnboundedSender<PropagationLinkPacket>>>,
}

/// The slot holding the outbound propagation node's Link. Clones share it; a
/// [`PropagationClient`](crate::propagation_client::PropagationClient) and a
/// [`DeliveryLinks`](crate::delivery_links::DeliveryLinks) given the same slot
/// download and deposit over one Link.
#[derive(Clone, Default)]
pub struct PropagationLinkSlot {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for PropagationLinkSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PropagationLinkSlot")
            .field("link_id", &self.current().map(|link| link.link_id()))
            .finish()
    }
}

impl PropagationLinkSlot {
    pub fn new() -> Self {
        Self::default()
    }

    /// The open Link's node and id.
    pub fn link(&self) -> Option<([u8; 16], [u8; 16])> {
        self.current().map(|link| (link.node, link.link_id()))
    }

    pub(crate) fn current(&self) -> Option<Arc<NodeLink>> {
        let current = self.inner.current.lock().unwrap_or_else(|e| e.into_inner());
        current.as_ref().filter(|link| link.is_open()).cloned()
    }

    /// The open Link to `node`.
    pub(crate) fn link_to(&self, node: [u8; 16]) -> Option<Arc<NodeLink>> {
        self.current().filter(|link| link.node == node)
    }

    /// The open Link to `node`, or one `open` establishes. Concurrent callers
    /// wait for one establishment; another node's Link is torn down.
    pub(crate) async fn open<E>(
        &self,
        node: [u8; 16],
        open: impl Future<Output = Result<LinkSession, E>>,
    ) -> Result<Arc<NodeLink>, E> {
        let _opening = self.inner.opening.lock().await;
        if let Some(link) = self.link_to(node) {
            return Ok(link);
        }
        let session = open.await?;
        Ok(self.install(node, session))
    }

    fn install(&self, node: [u8; 16], session: LinkSession) -> Arc<NodeLink> {
        let LinkSession {
            handle,
            mut events,
            mut resource_offers,
        } = session;
        let link_id = handle.link_id();
        let link = Arc::new(NodeLink {
            node,
            handle,
            closed: AtomicBool::new(false),
            inbound_size: AtomicUsize::new(0),
        });
        let observed = Arc::downgrade(&link);
        let inner = Arc::downgrade(&self.inner);
        tokio::spawn(async move {
            while let Some(event) = events.recv().await {
                match event {
                    LinkSessionEvent::ResourceStarted {
                        direction: LinkSessionResourceDirection::Inbound,
                        data_size,
                        ..
                    } => {
                        if let Some(link) = observed.upgrade() {
                            link.inbound_size.store(data_size, Ordering::Release);
                        }
                    }
                    // `set_packet_callback(propagation_transfer_signalling_packet)`
                    LinkSessionEvent::Packet { data, .. } => {
                        if let Some(inner) = inner.upgrade() {
                            let mut subscribers =
                                inner.subscribers.lock().unwrap_or_else(|e| e.into_inner());
                            subscribers.retain(|tx| {
                                tx.send(PropagationLinkPacket {
                                    link_id,
                                    data: data.clone(),
                                })
                                .is_ok()
                            });
                        }
                    }
                    LinkSessionEvent::Closed { .. } => break,
                    _ => {}
                }
            }
            if let Some(link) = observed.upgrade() {
                link.closed.store(true, Ordering::Release);
            }
        });
        tokio::spawn(async move {
            while let Some(offer) = resource_offers.recv().await {
                let _ = offer.reject().await;
            }
        });
        let previous = self
            .inner
            .current
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .replace(link.clone());
        if let Some(previous) = previous {
            previous.close();
        }
        link
    }

    /// Tear the Link down, if it is still `link_id`.
    pub(crate) fn close(&self, link_id: [u8; 16]) {
        let mut current = self.inner.current.lock().unwrap_or_else(|e| e.into_inner());
        if current
            .as_ref()
            .is_some_and(|link| link.link_id() == link_id)
            && let Some(link) = current.take()
        {
            link.close();
        }
    }

    /// Packets the node sends on its Links from now on.
    pub fn subscribe(&self) -> mpsc::UnboundedReceiver<PropagationLinkPacket> {
        let (tx, rx) = mpsc::unbounded_channel();
        self.inner
            .subscribers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(tx);
        rx
    }
}
