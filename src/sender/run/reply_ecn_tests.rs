//! Observe successive markings on one connected socket, without a capture driver.
use super::*;
#[cfg(target_os = "windows")]
use std::{mem::size_of, os::windows::io::AsRawSocket, ptr};
#[cfg(target_os = "windows")]
use windows_sys::Win32::Networking::WinSock::{
    WSAGetLastError, WSASendMsg, CMSGHDR, IPPROTO_IP, IPPROTO_IPV6, IPV6_ECN, IP_ECN, WSABUF,
    WSAEACCES, WSAEINVAL, WSAEMSGSIZE, WSAENOPROTOOPT, WSAEOPNOTSUPP, WSAEWOULDBLOCK, WSAMSG,
};

// Independent peer. Winsock permits sending Not-ECT and ECT but rejects CE.
#[cfg(target_os = "windows")]
fn send_marked(peer: &UdpSocket, mut reply: Vec<u8>, ecn: u8) {
    #[repr(C)]
    struct Mark {
        header: CMSGHDR,
        ecn: i32,
    }
    let (level, kind) = if peer.local_addr().unwrap().is_ipv6() {
        (IPPROTO_IPV6, IPV6_ECN)
    } else {
        (IPPROTO_IP, IP_ECN)
    };
    let mut mark = Mark {
        header: CMSGHDR {
            cmsg_len: size_of::<CMSGHDR>() + size_of::<i32>(),
            cmsg_level: level,
            cmsg_type: kind,
        },
        ecn: i32::from(ecn),
    };
    let mut body = WSABUF {
        len: reply.len() as u32,
        buf: reply.as_mut_ptr(),
    };
    let message = WSAMSG {
        lpBuffers: &mut body,
        dwBufferCount: 1,
        Control: WSABUF {
            len: size_of::<Mark>() as u32,
            buf: ptr::from_mut(&mut mark).cast(),
        },
        ..Default::default()
    };
    let mut sent = 0;
    // SAFETY: peer is connected, both buffers remain live for the synchronous
    // call and the control record is aligned for the native Winsock header.
    let result = unsafe {
        WSASendMsg(
            peer.as_raw_socket() as _,
            &message,
            0,
            &mut sent,
            ptr::null_mut(),
            None,
        )
    };
    if result != 0 {
        // SAFETY: read the thread-local error immediately after the failed send.
        panic!("WSASendMsg: {}", unsafe { WSAGetLastError() });
    }
    assert_eq!(sent as usize, reply.len());
}

async fn read(sender: &mut SenderRun) -> std::io::Result<Datagram> {
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let result = recv_datagram(
                &sender.socket,
                &mut sender.recv_buf,
                &mut sender.cmsg_buf,
                sender.receive,
                ClockFormat::NTP,
            )
            .await;
            if !matches!(&result, Err(e) if e.kind() == std::io::ErrorKind::WouldBlock) {
                return result;
            }
        }
    })
    .await
    .expect("socket did not deliver the queued reply")
}

#[tokio::test]
async fn reply_ecn_changes_per_datagram_on_one_socket() {
    for ip in ["127.0.0.1", "::1"] {
        for auth in [false, true] {
            let (mut sender, peer) = open(ip, auth, 4, ClockFormat::NTP).await;
            #[cfg(target_os = "windows")]
            assert!(
                sender.receive.reply_ecn.is_some(),
                "WSARecvMsg unavailable on {ip}"
            );
            peer.connect(sender.socket.local_addr().unwrap())
                .await
                .unwrap();
            let output = crate::stats::StatsOutput::new(crate::stats::OutputFormat::Json).unwrap();
            for (index, ecn) in [2, 0, 1].into_iter().enumerate() {
                let request = next_probe(&mut sender, &peer).await;
                let mut fields = reply_fields(&request, auth, index as u32 + 1);
                let base = if auth { 112 } else { 44 };
                fields[base + 21] = 2 << 2; // EC2 reports ECT(0)
                fields[base + 22] = 0xb0; // EC1 = ECT(0), RPE = 3
                let reply = signed_reply(fields, auth);
                #[cfg(target_os = "windows")]
                send_marked(&peer, reply, ecn);
                #[cfg(not(target_os = "windows"))]
                {
                    set_egress_tos(&peer, ip == "::1", ecn).unwrap();
                    peer.send(&reply).await.unwrap();
                }
                let packet = read(&mut sender).await.unwrap();
                assert_eq!(packet.ecn, Some(ecn), "{ip} auth={auth}");
                sender.on_reply(&output, packet.len, packet.t4, packet.ecn);
            }
            let summary = sender.measurements.snapshot().ecn.unwrap();
            assert_eq!(summary.reply_ip_ecn, [1, 1, 1, 0]);
            assert_eq!(summary.unavailable_reply_ip_ecn, 0);
            assert_eq!(summary.reverse.bleaching, 1);
            assert_eq!(summary.reverse.transitions[2], [1, 1, 1, 0]);
            assert_eq!(summary.configured_egress_ecn, Some(2));
            assert_eq!(summary.forward.transitions[2][2], 3);
            assert_eq!(summary.forward.unknown, 0);
            assert_eq!(sender.congestion.as_ref().unwrap().summary().ce_replies, 0);
        }
    }
}

#[cfg(target_os = "windows")]
#[tokio::test]
async fn winsock_probe_marks_reach_the_peer_before_forward_comparison() {
    for ip in ["127.0.0.1", "::1"] {
        for auth in [false, true] {
            for ecn in 0..=2 {
                let (mut sender, peer) =
                    open_profile(ip, auth, 4, ClockFormat::NTP, ecn, false).await;
                let addr = sender.socket.local_addr().unwrap();
                peer.connect(addr).await.unwrap();
                let receiver = ReplyEcn::enable(&peer, addr.ip()).unwrap();
                assert_eq!(
                    sender
                        .measurements
                        .snapshot()
                        .ecn
                        .unwrap()
                        .configured_egress_ecn,
                    None
                );
                let mut buf = [0; 2048];
                for report in [true, false] {
                    sender.send_probe(report).await.unwrap();
                    let (len, observed) = tokio::time::timeout(
                        Duration::from_secs(2),
                        peer.async_io(tokio::io::Interest::READABLE, || {
                            receiver.recv(&peer, &mut buf)
                        }),
                    )
                    .await
                    .unwrap()
                    .unwrap();
                    assert_eq!(observed, Some(ecn), "{ip} auth={auth}");
                    assert!(len >= if auth { 112 } else { 44 });
                    if auth {
                        assert_eq!(&buf[96..112], &sign(&buf[..96]));
                    }
                    assert_eq!(
                        sender
                            .measurements
                            .snapshot()
                            .ecn
                            .unwrap()
                            .configured_egress_ecn,
                        observed
                    );
                }
                let unsupported = std::io::Error::from_raw_os_error(WSAEOPNOTSUPP);
                assert!(
                    !sender.fallback_probe_ecn(&unsupported),
                    "cannot switch a live baseline"
                );
            }
        }
    }
}

#[cfg(target_os = "windows")]
#[tokio::test]
async fn winsock_probe_fallback_is_bounded_and_keeps_the_baseline_unknown() {
    for code in [WSAENOPROTOOPT, WSAEOPNOTSUPP] {
        let (mut sender, peer) = open("127.0.0.1", true, 2, ClockFormat::NTP).await;
        for other in [WSAEWOULDBLOCK, WSAEMSGSIZE, WSAEACCES, WSAEINVAL] {
            assert!(!sender.fallback_probe_ecn(&std::io::Error::from_raw_os_error(other)));
        }
        let short = Ok((
            1,
            ProbeStamp {
                at: Instant::now(),
                t1: 0,
            },
        ));
        assert!(sender.finish_probe_send(0, 112, true, short).is_err());
        assert_eq!(sender.packets_sent, 0);
        assert_eq!(
            sender
                .measurements
                .snapshot()
                .ecn
                .unwrap()
                .configured_egress_ecn,
            None
        );

        let unsupported = std::io::Error::from_raw_os_error(code);
        assert!(sender.fallback_probe_ecn(&unsupported));
        assert!(!sender.fallback_probe_ecn(&unsupported));
        let request = next_probe(&mut sender, &peer).await;
        let reply = reflected(&request, true, 1);
        sender.recv_buf[..reply.len()].copy_from_slice(&reply);
        let output = crate::stats::StatsOutput::new(crate::stats::OutputFormat::Json).unwrap();
        sender.on_reply(&output, reply.len(), None, None);
        let ecn = sender.measurements.snapshot().ecn.unwrap();
        assert_eq!(ecn.configured_egress_ecn, None);
        assert_eq!(ecn.forward.unknown_reasons.local_marking_unavailable, 1);
        assert_eq!(sender.congestion.as_ref().unwrap().summary().ce_replies, 1);
    }
}

#[cfg(target_os = "windows")]
#[tokio::test]
async fn winsock_ecn_preserves_oversize_errors() {
    for ip in ["127.0.0.1", "::1"] {
        let (mut sender, peer) = open(ip, true, 2, ClockFormat::NTP).await;
        assert!(sender.receive.reply_ecn.is_some());
        let addr = sender.socket.local_addr().unwrap();
        sender.recv_buf.resize(1, 0);
        peer.send_to(&[1, 2], addr).await.unwrap();
        assert_eq!(
            read(&mut sender).await.err().unwrap().raw_os_error(),
            Some(WSAEMSGSIZE)
        );
    }
}

#[tokio::test]
async fn missing_reply_metadata_keeps_forward_ce() {
    for ip in ["127.0.0.1", "::1"] {
        let (mut sender, peer) = open(ip, true, 2, ClockFormat::NTP).await;
        let addr = sender.socket.local_addr().unwrap();
        // Simulate ordinary UDP receive when the provider lacks ECN support.
        sender.receive = ReceiveOptions::default();
        let request = next_probe(&mut sender, &peer).await;
        peer.send_to(&reflected(&request, true, 1), addr)
            .await
            .unwrap();
        let packet = read(&mut sender).await.unwrap();
        assert_eq!(packet.ecn, None);
        let output = crate::stats::StatsOutput::new(crate::stats::OutputFormat::Json).unwrap();
        sender.on_reply(&output, packet.len, packet.t4, packet.ecn);
        let summary = sender.measurements.snapshot().ecn.unwrap();
        assert_eq!(summary.unavailable_reply_ip_ecn, 1);
        assert_eq!(summary.reply_ip_ecn, [0; 4]);
        assert_eq!(
            sender
                .congestion
                .as_ref()
                .unwrap()
                .summary()
                .backoffs_applied,
            1
        );
    }
}

/// qWAVE may decline loopback flows. Use a routable lab address to require
/// real QoS admission and readback without transmitting a STAMP probe.
#[cfg(windows)]
#[tokio::test]
#[ignore = "requires a Windows QoS-capable route and permission to set DSCP"]
async fn qwave_confirms_nonzero_dscp_on_a_shared_sender_socket() {
    let peer = std::env::var("STAMP_QWAVE_PEER").expect("set STAMP_QWAVE_PEER to a lab IP");
    let ip: std::net::IpAddr = peer.parse().unwrap();
    assert!(!ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast());
    let mut conf = Configuration::parse_from([
        "test",
        "--local-addr",
        if ip.is_ipv6() { "::" } else { "0.0.0.0" },
        "--local-port",
        "0",
        "--remote-addr",
        &peer,
        "--hwtstamp",
        "off",
        "--cos",
        "--dscp",
        "46",
        "--ecn",
        "2",
    ]);
    conf.validate().unwrap();
    let transport = Transport::open(&conf, true).await.unwrap();
    let flow = Arc::downgrade(transport.dscp_flow.as_ref().expect("DSCP 46 readback"));
    let other = transport.clone();
    drop(transport);
    assert_eq!(flow.strong_count(), 1);
    drop(other);
    assert!(flow.upgrade().is_none());

    conf.dscp = 0;
    assert!(Transport::open(&conf, false)
        .await
        .unwrap()
        .dscp_flow
        .is_none());
    conf.dscp = 46;
    conf.cos = false;
    assert!(Transport::open(&conf, false)
        .await
        .unwrap()
        .dscp_flow
        .is_none());
}
