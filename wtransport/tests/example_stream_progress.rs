#![cfg(feature = "self-signed")]

use std::net::SocketAddr;
use std::time::Duration;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use wtransport::endpoint::endpoint_side::Client;
use wtransport::error::StreamWriteError;
use wtransport::ClientConfig;
use wtransport::Connection;
use wtransport::Endpoint;
use wtransport::Identity;
use wtransport::ServerConfig;
use wtransport::VarInt;

#[path = "../examples/common/mod.rs"]
mod common;

const TEST_TIMEOUT: Duration = Duration::from_secs(5);

async fn start_server(
    limits: common::ConnectionLimits,
) -> (Endpoint<Client>, Connection, JoinHandle<()>) {
    let identity = Identity::self_signed(["localhost"]).unwrap();
    let certificate_hash = identity.certificate_chain().as_slice()[0].hash();
    let bind_address = SocketAddr::from(([127, 0, 0, 1], 0));

    let server = Endpoint::server(
        ServerConfig::builder()
            .with_bind_address(bind_address)
            .with_identity(identity)
            .build(),
    )
    .unwrap();
    let server_address = server.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        let session_request = server.accept().await.await.unwrap();
        let connection = session_request.accept().await.unwrap();
        let _ = common::handle_connection(connection, limits).await;
    });

    let client = Endpoint::client(
        ClientConfig::builder()
            .with_bind_address(bind_address)
            .with_server_certificate_hashes([certificate_hash])
            .build(),
    )
    .unwrap();
    let url = format!("https://{server_address}/");
    let connection = client.connect(url.as_str()).await.unwrap();

    (client, connection, server_task)
}

async fn shutdown(connection: Connection, server_task: JoinHandle<()>) {
    connection.close(VarInt::from_u32(0), b"test finished");
    timeout(TEST_TIMEOUT, server_task)
        .await
        .expect("server task did not stop")
        .unwrap();
}

#[tokio::test]
async fn stalled_streams_do_not_block_healthy_operations() {
    let (accepted_tx, mut accepted_rx) = tokio::sync::mpsc::unbounded_channel();
    let limits = common::ConnectionLimits {
        accepted_stream: Some(accepted_tx),
        ..common::ConnectionLimits::DEFAULT
    };
    let (_client, connection, server_task) = start_server(limits).await;

    let _stalled_bi = connection.open_bi().await.unwrap().await.unwrap();
    let _stalled_uni = connection.open_uni().await.unwrap().await.unwrap();

    timeout(TEST_TIMEOUT, async {
        accepted_rx.recv().await.unwrap();
        accepted_rx.recv().await.unwrap();
    })
    .await
    .expect("stalled streams were not accepted");

    connection.send_datagram(b"ping").unwrap();
    let datagram = timeout(TEST_TIMEOUT, connection.receive_datagram())
        .await
        .expect("datagram ACK timed out")
        .unwrap();
    assert_eq!(&datagram[..], b"ACK");

    let (mut send, mut recv) = timeout(TEST_TIMEOUT, async {
        connection.open_bi().await.unwrap().await.unwrap()
    })
    .await
    .expect("bi stream open timed out");
    send.write_all(b"hello").await.unwrap();

    let mut buffer = [0; 3];
    timeout(TEST_TIMEOUT, recv.read_exact(&mut buffer))
        .await
        .expect("bi ACK timed out")
        .unwrap();
    assert_eq!(&buffer, b"ACK");

    let mut send = timeout(TEST_TIMEOUT, async {
        connection.open_uni().await.unwrap().await.unwrap()
    })
    .await
    .expect("uni stream open timed out");
    send.write_all(b"hello").await.unwrap();

    let mut recv = timeout(TEST_TIMEOUT, connection.accept_uni())
        .await
        .expect("uni ACK stream timed out")
        .unwrap();
    let mut buffer = [0; 3];
    timeout(TEST_TIMEOUT, recv.read_exact(&mut buffer))
        .await
        .expect("uni ACK timed out")
        .unwrap();
    assert_eq!(&buffer, b"ACK");

    shutdown(connection, server_task).await;
}

#[tokio::test]
async fn over_budget_streams_are_stopped() {
    let limits = common::ConnectionLimits {
        max_active_streams: 1,
        stream_timeout: Duration::from_secs(30),
        ..common::ConnectionLimits::DEFAULT
    };
    let (_client, connection, server_task) = start_server(limits).await;

    let mut first = connection.open_uni().await.unwrap().await.unwrap();
    let mut second = connection.open_uni().await.unwrap().await.unwrap();

    let stopped = timeout(TEST_TIMEOUT, async {
        tokio::select! {
            result = first.stopped() => result,
            result = second.stopped() => result,
        }
    })
    .await
    .expect("over-budget stream was not stopped");
    assert!(matches!(stopped, StreamWriteError::Stopped(_)));

    shutdown(connection, server_task).await;
}

#[tokio::test]
async fn stalled_streams_are_stopped_after_timeout() {
    let limits = common::ConnectionLimits {
        max_active_streams: 2,
        stream_timeout: Duration::from_millis(200),
        ..common::ConnectionLimits::DEFAULT
    };
    let (_client, connection, server_task) = start_server(limits).await;

    let (mut bi_send, _bi_recv) = connection.open_bi().await.unwrap().await.unwrap();
    let mut uni_send = connection.open_uni().await.unwrap().await.unwrap();

    let (bi_stopped, uni_stopped) = timeout(TEST_TIMEOUT, async {
        tokio::join!(bi_send.stopped(), uni_send.stopped())
    })
    .await
    .expect("stalled streams were not stopped");
    assert!(matches!(bi_stopped, StreamWriteError::Stopped(_)));
    assert!(matches!(uni_stopped, StreamWriteError::Stopped(_)));

    shutdown(connection, server_task).await;
}
