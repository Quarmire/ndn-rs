//! Runs the shared `ndn_transport::contract` suite over real OS-socket faces
//! (`UdpFace`, `TcpFace`, `IpcFace`) through `Face::from_transport`.

#![cfg(not(target_arch = "wasm32"))]

use std::sync::Arc;

use ndn_face::local::{IpcListener, ipc_face_connect};
use ndn_face::net::tcp::{tcp_face_connect, tcp_face_from_stream};
use ndn_face::net::udp::UdpFace;
use ndn_transport::contract::{
    ContractPair, assert_send_batch_order, assert_side_refusal_contract,
};
use ndn_transport::{Face, FaceId, Transport};
use tokio::net::{TcpListener, UdpSocket};

#[tokio::test]
async fn udp_face_satisfies_shared_transport_contract() {
    let s1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let s2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let a1 = s1.local_addr().unwrap();
    let a2 = s2.local_addr().unwrap();
    let tx = UdpFace::from_socket(FaceId(1), s1, a2);
    let rx = Arc::new(UdpFace::from_socket(FaceId(2), s2, a1));

    let rx_r = Arc::clone(&rx);
    let mut pair = ContractPair {
        face: Arc::new(Face::from_transport(tx)),
        recv_peer: Box::new(move || {
            let r = Arc::clone(&rx_r);
            Box::pin(async move { r.recv_bytes().await.ok() })
        }),
        recv_side_peer: None,
        close_peer: Box::new(move || drop(rx)),
    };
    assert_send_batch_order(&mut pair, 24).await;
    assert_side_refusal_contract(&mut pair).await;
}

#[tokio::test]
async fn tcp_face_satisfies_shared_transport_contract() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (c, s) = tokio::join!(tcp_face_connect(FaceId(1), addr), listener.accept());
    let tx = c.unwrap();
    let rx = Arc::new(tcp_face_from_stream(FaceId(2), s.unwrap().0));

    let rx_r = Arc::clone(&rx);
    let mut pair = ContractPair {
        face: Arc::new(Face::from_transport(tx)),
        recv_peer: Box::new(move || {
            let r = Arc::clone(&rx_r);
            Box::pin(async move { r.recv_bytes().await.ok() })
        }),
        recv_side_peer: None,
        close_peer: Box::new(move || drop(rx)),
    };
    assert_send_batch_order(&mut pair, 32).await;
    assert_side_refusal_contract(&mut pair).await;
}

#[cfg(unix)]
#[tokio::test]
async fn ipc_face_satisfies_shared_transport_contract() {
    let path = format!("/tmp/ndn-face-contract-{}.sock", std::process::id());
    let _ = std::fs::remove_file(&path);
    let listener = IpcListener::bind(&path).unwrap();
    let (c, s) = tokio::join!(
        ipc_face_connect(FaceId(1), &path),
        listener.accept(FaceId(2))
    );
    let tx = c.unwrap();
    let rx = Arc::new(s.unwrap());
    let path_drop = path.clone();

    let rx_r = Arc::clone(&rx);
    let mut pair = ContractPair {
        face: Arc::new(Face::from_transport(tx)),
        recv_peer: Box::new(move || {
            let r = Arc::clone(&rx_r);
            Box::pin(async move { r.recv_bytes().await.ok() })
        }),
        recv_side_peer: None,
        close_peer: Box::new(move || {
            drop(rx);
            let _ = std::fs::remove_file(&path_drop);
        }),
    };
    assert_send_batch_order(&mut pair, 32).await;
    assert_side_refusal_contract(&mut pair).await;
    (pair.close_peer)();
}
