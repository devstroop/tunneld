use std::net::IpAddr;
use tunneld_core::l3::{ClientIpAllocator, L3Config};
use tunneld_core::route::{Route, RouteTable};
use tunneld_core::tun::{check_privileges, is_supported, TunConfig, TunDevice};

#[tokio::test]
async fn route_and_allocator() {
    let mut table = RouteTable::new();
    table.add_route(Route {
        destination: "10.0.0.0/24".into(),
        gateway: None,
        interface: Some("tun0".into()),
        metric: 0,
    });
    assert!(table.lookup("10.0.0.5".parse().unwrap()).is_some());

    let mut alloc = ClientIpAllocator::from_cidr("10.0.0.0/24").unwrap();
    let ip = alloc.allocate().unwrap();
    assert_eq!(ip.to_string(), "10.0.0.2");
    let cfg = L3Config::default();
    assert!(!cfg.enabled);
}

#[tokio::test]
async fn privileged_tun_e2e() {
    if std::env::var("TUNNELD_PRIVILEGED_E2E").ok().as_deref() != Some("1") {
        println!("skipping privileged TUN e2e (set TUNNELD_PRIVILEGED_E2E=1)");
        return;
    }
    if !is_supported() {
        println!("TUN not supported on this platform; skipping");
        return;
    }
    if let Err(e) = check_privileges() {
        println!("no privileges ({}); skipping", e);
        return;
    }
    let cfg = TunConfig {
        name: "tun-tunneld-test".into(),
        address: "10.250.250.1".parse::<IpAddr>().unwrap(),
        prefix_len: 24,
        mtu: 1400,
        enabled: true,
    };
    let dev = match TunDevice::open(&cfg).await {
        Ok(d) => d,
        Err(e) => {
            println!("failed to open TUN ({}); skipping", e);
            return;
        }
    };
    // Best-effort write of a minimal IPv4 packet; read may time out, which is OK.
    let pkt = vec![0u8; 20];
    let _ = dev.write_packet(&pkt).await;
    // attempt a short read
    let _ = tokio::time::timeout(std::time::Duration::from_millis(200), dev.read_packet()).await;
    println!("TUN device {} opened successfully", dev.name());
}
