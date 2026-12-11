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

#[test]
fn route_table_mesh_routes() {
    let mut table = RouteTable::new();
    table.add_mesh_route("10.1.0.0/16", "10.0.0.2".parse().unwrap(), 5);
    assert!(table.is_mesh_destination("10.1.2.3".parse().unwrap()));
    assert_eq!(table.mesh_routes().len(), 1);
    assert!(table
        .lookup("10.1.2.3".parse().unwrap())
        .unwrap()
        .gateway
        .is_some());
}

#[test]
fn icmp_handling_non_privileged() {
    // Build a minimal ICMP echo request and ensure handle_icmp produces a reply.
    use tunneld_proto::packet::*;
    let mut ip = IpPacket::V4 {
        header: Ipv4Header {
            version: 4,
            ihl: 5,
            dscp_ecn: 0,
            total_len: 0,
            id: 1,
            flags: 0,
            frag_offset: 0,
            ttl: 64,
            protocol: IPPROTO_ICMP,
            checksum: 0,
            src: "192.168.1.5".parse().unwrap(),
            dst: "8.8.8.8".parse().unwrap(),
            options: vec![],
        },
        payload: vec![],
    };
    let mut icmp = IcmpMessage {
        icmp_type: ICMP4_ECHO_REQUEST,
        code: 0,
        checksum: 0,
        rest: [0; 4],
        payload: b"ping".to_vec(),
    };
    icmp.set_echo_id_seq(42, 7);
    icmp.compute_checksum_ipv4();
    ip = IpPacket::V4 {
        header: match ip {
            IpPacket::V4 { header, .. } => header,
            _ => unreachable!(),
        },
        payload: icmp.to_bytes(),
    };
    let reply = tunneld_core::l3::handle_icmp(&ip, "10.0.0.1".parse().unwrap()).unwrap();
    assert_eq!(reply.src().to_string(), "8.8.8.8");
    assert_eq!(reply.dst().to_string(), "192.168.1.5");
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

#[test]
fn multi_origin_l3_packet_routing() {
    use tunneld_core::route::RouteTable;
    use tunneld_proto::{decode, encode, packet::IpPacket, L3Packet};

    let mut table = RouteTable::new();
    table.add_mesh_route("10.1.0.0/16", "10.0.0.2".parse().unwrap(), 5);
    table.add_mesh_route("10.2.0.0/16", "10.0.0.3".parse().unwrap(), 5);

    for (dst_ip, expected_gw) in [([10u8, 1, 2, 3], "10.0.0.2"), ([10u8, 2, 9, 9], "10.0.0.3")] {
        let mut bytes = vec![0u8; 20];
        bytes[0] = 0x45;
        bytes[2] = 0;
        bytes[3] = 20;
        bytes[12..16].copy_from_slice(&[10, 0, 0, 9]);
        bytes[16..20].copy_from_slice(&dst_ip);
        let ip = IpPacket::parse(&bytes).unwrap();
        let lp = L3Packet {
            bytes: ip.to_bytes(),
        };
        let encoded = encode(&lp).unwrap();
        let decoded: L3Packet = decode(&encoded).unwrap();
        let inner = IpPacket::parse(&decoded.bytes).unwrap();
        let route = table.lookup(inner.dst()).unwrap();
        assert_eq!(route.gateway.unwrap().to_string(), expected_gw);
    }
}
