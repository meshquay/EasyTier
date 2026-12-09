//! Explicitly invoked endpoint for isolated raw-socket integration tests.
use super::*;
use easytier_core::{
    packet::ZCPacket,
    socket::tcp::{TcpSocketPurpose, VirtualTcpSocket},
    tunnel::framed::{FramedReader, FramedWriter},
};
use futures::{SinkExt, StreamExt};
use tokio::io::{AsyncRead, AsyncWrite};

fn setting(name: &str, default: usize) -> usize {
    std::env::var(name).map_or(default, |value| value.parse().expect(name))
}

async fn send_frames<S: AsyncWrite + Send + Unpin + 'static>(socket: S, count: usize) {
    let mut writer = FramedWriter::new(socket);
    let interval = Duration::from_micros(setting("ET_FAKETCP_TEST_INTERVAL_US", 1000) as u64);
    let mut ticks = tokio::time::interval(interval);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    for index in 0..count {
        ticks.tick().await;
        let mut payload = vec![0x5a; 1024];
        payload[..8].copy_from_slice(&(index as u64).to_be_bytes());
        if index == 1 {
            payload[8..22].copy_from_slice(b"ETFT_DROP_ONCE");
        }
        writer
            .send(ZCPacket::new_with_payload(&payload))
            .await
            .unwrap();
    }
    // Keep the decoy live while the peer drains queued data.
    tokio::time::sleep(Duration::from_secs(2)).await;
    println!(
        "FAKETCP_TEST_SENT count={count} payload_bytes={}",
        count * 1024
    );
}

async fn receive_frames<S: AsyncRead + Send + Unpin + 'static>(socket: S, count: usize) {
    let mut reader = FramedReader::new(socket, 2000);
    let mut seen = vec![false; count];
    let mut received = 0;
    tokio::time::timeout(Duration::from_secs(65), async {
        while let Some(packet) = reader.next().await {
            let packet = packet.expect("invalid frame received");
            let payload = packet.payload();
            assert_eq!(payload.len(), 1024);
            let index = u64::from_be_bytes(payload[..8].try_into().unwrap()) as usize;
            assert!(index < count, "out-of-range payload sequence");
            assert!(!seen[index], "duplicate application frame {index}");
            assert!(payload[22..].iter().all(|byte| *byte == 0x5a));
            seen[index] = true;
            received += 1;
            if index == count - 1 {
                break;
            }
        }
    })
    .await
    .expect("stream did not reach the final frame");
    let missing: Vec<_> = seen
        .iter()
        .enumerate()
        .filter_map(|(index, present)| (!present).then_some(index))
        .collect();
    println!(
        "FAKETCP_TEST_RECEIVED count={received} last={} missing={missing:?}",
        count - 1
    );
    if setting("ET_FAKETCP_TEST_DROPPED", 0) == 1 {
        assert_eq!(
            missing,
            [1],
            "later frames must survive the deliberately missing frame"
        );
    } else {
        assert!(missing.is_empty(), "unexpected application frame loss");
    }
}

#[tokio::test]
#[ignore = "requires root packet capture and isolated network endpoints"]
async fn faketcp_namespace_endpoint() {
    assert_eq!(
        unsafe { nix::libc::geteuid() },
        0,
        "raw endpoint requires root"
    );
    let role = std::env::var("ET_FAKETCP_TEST_ROLE").expect("ET_FAKETCP_TEST_ROLE");
    let local = std::env::var("ET_FAKETCP_TEST_BIND")
        .expect("ET_FAKETCP_TEST_BIND")
        .parse()
        .unwrap();
    let count = setting("ET_FAKETCP_TEST_COUNT", 128);
    assert!(count >= 3);
    let ordinary_tcp = std::env::var("ET_FAKETCP_TEST_TRANSPORT").as_deref() == Ok("tcp");
    if role == "listen" {
        if ordinary_tcp {
            let listener = tokio::net::TcpListener::bind(local).await.unwrap();
            println!("FAKETCP_TEST_READY transport=tcp");
            let (socket, _) = listener.accept().await.unwrap();
            receive_frames(socket, count).await;
        } else {
            let listener = PunchListener::bind(
                TcpBindOptions::default()
                    .with_local_addr(Some(local))
                    .with_need_protect(false),
            )
            .await
            .unwrap();
            println!("FAKETCP_TEST_READY transport=faketcp");
            let (socket, peer) = listener.accept().await.unwrap();
            assert!(socket.transport_label().unwrap().starts_with("faketcp_"));
            println!(
                "FAKETCP_TEST_CONNECTED local={} remote={peer}",
                socket.local_addr().unwrap()
            );
            receive_frames(socket, count).await;
        }
    } else {
        assert_eq!(role, "connect");
        let remote = std::env::var("ET_FAKETCP_TEST_REMOTE")
            .expect("ET_FAKETCP_TEST_REMOTE")
            .parse()
            .unwrap();
        if ordinary_tcp {
            let socket = tokio::net::TcpSocket::new_v4().unwrap();
            socket.bind(local).unwrap();
            send_frames(socket.connect(remote).await.unwrap(), count).await;
        } else {
            let socket = connect(
                TcpConnectOptions::hole_punch(remote, Some(local))
                    .with_purpose(TcpSocketPurpose::FakeTcpHolePunch)
                    .with_bind(
                        TcpBindOptions::default()
                            .with_local_addr(Some(local))
                            .with_need_protect(false),
                    ),
            )
            .await
            .unwrap();
            assert!(socket.transport_label().unwrap().starts_with("faketcp_"));
            println!(
                "FAKETCP_TEST_CONNECTED local={} remote={}",
                socket.local_addr().unwrap(),
                socket.peer_addr().unwrap()
            );
            send_frames(socket, count).await;
        }
    }
}
