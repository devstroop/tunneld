use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::UdpSocket;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn udp_echo() {
    // echo server
    let echo_addr: SocketAddr = "127.0.0.1:19101".parse().unwrap();
    tokio::spawn(async move {
        let sock = UdpSocket::bind(echo_addr).await.unwrap();
        let mut buf = [0u8; 1024];
        loop {
            let (n, addr) = sock.recv_from(&mut buf).await.unwrap();
            let _ = sock.send_to(&buf[..n], addr).await;
        }
    });

    let relay_addr: SocketAddr = "127.0.0.1:19100".parse().unwrap();
    tokio::spawn(async move {
        tunneld_relay::run(relay_addr).await.unwrap();
    });
    tokio::time::sleep(Duration::from_millis(300)).await;

    let origin_relay = relay_addr;
    tokio::spawn(async move {
        tunneld_origin::run(origin_relay).await.unwrap();
    });
    tokio::time::sleep(Duration::from_millis(300)).await;

    let listen_addr: SocketAddr = "127.0.0.1:19098".parse().unwrap();
    let target = "127.0.0.1:19101".to_string();
    let relay_for_client = relay_addr;
    tokio::spawn(async move {
        tunneld_client::run(relay_for_client, listen_addr, target, false)
            .await
            .unwrap();
    });
    tokio::time::sleep(Duration::from_millis(500)).await;

    let sock = UdpSocket::bind("0.0.0.0:0").await.unwrap();
    sock.send_to(b"hello-udp", "127.0.0.1:19098").await.unwrap();
    let mut buf = [0u8; 1024];
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), sock.recv_from(&mut buf))
        .await
        .expect("timeout")
        .expect("recv");
    assert_eq!(&buf[..n], b"hello-udp");
}
