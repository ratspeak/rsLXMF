//! Two transport actors joined in memory, for tests over real Links.
use bytes::Bytes;
use rns_transport::constants::{InterfaceDirection, InterfaceMode};
use rns_transport::messages::{
    InboundPacket, InterfaceEntry, TransportMessage, TransportQuery, TransportQueryResponse,
};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

/// Two transport actors joined by one interface each way.
pub(crate) async fn pipe() -> (
    mpsc::Sender<TransportMessage>,
    mpsc::Sender<TransportMessage>,
    Vec<JoinHandle<()>>,
) {
    // Upstream's default announce value takes seconds to stamp in a debug build.
    let policy = rns_transport::stamps::StampPolicy {
        stamps_enforced: false,
        lr_stamps_enforced: false,
        destination_value: 8.0,
        destination_cost: 6.0,
        pr_value: 8.0,
        pr_cost: 6.0,
        lr_cost: 2.0,
        ..Default::default()
    };
    rns_runtime::destination_stamper::configure(policy.clone(), None);
    async fn side(
        policy: rns_transport::stamps::StampPolicy,
    ) -> (
        mpsc::Sender<TransportMessage>,
        rns_transport::InterfaceTransportSender,
        mpsc::Receiver<Bytes>,
        JoinHandle<()>,
    ) {
        let (actor, tx) = rns_transport::actor::TransportActor::new();
        tx.send(TransportMessage::SetStampPolicy { policy })
            .await
            .unwrap();
        let (out_tx, out_rx) = mpsc::channel(1024);
        let mut entry = InterfaceEntry::new(
            "pipe".into(),
            InterfaceMode::Full,
            InterfaceDirection::bidirectional(),
            1_000_000,
            500,
            out_tx,
        );
        let incoming = rns_transport::InterfaceTransportSender::new(1, tx.clone());
        entry.owner = incoming.owner();
        entry.owner.mark_registered();
        entry.ingress = rns_transport::ingress::IngressController::disabled();
        tx.send(TransportMessage::RegisterInterface { id: 1, entry })
            .await
            .unwrap();
        (tx, incoming, out_rx, tokio::spawn(actor.run()))
    }
    fn forward(
        mut out_rx: mpsc::Receiver<Bytes>,
        incoming: rns_transport::InterfaceTransportSender,
    ) -> JoinHandle<()> {
        tokio::spawn(async move {
            while let Some(raw) = out_rx.recv().await {
                let event = incoming.event(TransportMessage::Inbound(InboundPacket {
                    raw,
                    interface_id: 1,
                    rssi: None,
                    snr: None,
                    q: None,
                }));
                if incoming.actor_sender().send(event).await.is_err() {
                    break;
                }
            }
        })
    }
    let (client_tx, client_in, client_out, client_actor) = side(policy.clone()).await;
    let (hub_tx, hub_in, hub_out, hub_actor) = side(policy).await;
    let tasks = vec![
        client_actor,
        hub_actor,
        forward(client_out, hub_in),
        forward(hub_out, client_in),
    ];
    (client_tx, hub_tx, tasks)
}

pub(crate) async fn query(
    transport_tx: &mpsc::Sender<TransportMessage>,
    query: TransportQuery,
) -> Option<TransportQueryResponse> {
    let (response_tx, response) = oneshot::channel();
    transport_tx
        .send(TransportMessage::Rpc { query, response_tx })
        .await
        .ok()?;
    tokio::time::timeout(Duration::from_secs(5), response)
        .await
        .ok()?
        .ok()
}

/// Wait until `transport_tx` has a path to `dest`.
pub(crate) async fn await_path(transport_tx: &mpsc::Sender<TransportMessage>, dest: [u8; 16]) {
    tokio::time::timeout(Duration::from_secs(10), async {
        while !matches!(
            query(transport_tx, TransportQuery::HasPath { dest }).await,
            Some(TransportQueryResponse::BoolResult(true))
        ) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("a path is learned");
}
