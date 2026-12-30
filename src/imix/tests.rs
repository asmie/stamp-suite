use super::*;
use crate::{
    crypto::HmacKey,
    sender::{build_auth_packet_with_tlvs, build_unauth_packet_with_tlvs},
    tlv::{ExtraPaddingTlv, MicroSessionIdTlv, TypedTlv},
};

fn resolve(input: &str, layout: Layout) -> Result<Plan, String> {
    input.parse::<Imix>()?.resolve(layout, None)
}

#[test]
fn ordered_input_keeps_duplicates_and_distinguishes_empty_padding() {
    let plan = resolve("44, 48, 257, 44", Layout::default()).unwrap();
    assert_eq!(plan.seed, None);
    let sizes: Vec<_> = plan
        .steps
        .iter()
        .map(|s| (s.payload_bytes, s.padding_bytes))
        .collect();
    assert_eq!(
        sizes,
        [(44, None), (48, Some(0)), (257, Some(209)), (44, None)]
    );
    for size in 45..48 {
        let err = resolve(&format!("44,{size}"), Layout::default()).unwrap_err();
        assert!(
            err.contains("entry 2") && err.contains("at least 48"),
            "{err}"
        );
    }
}

#[test]
fn weighted_input_requires_a_seed_and_never_expands_weights() {
    let layout = Layout::default();
    let mix: Imix = "128:4294967295, 512:2, 128:1".parse().unwrap();
    assert!(mix.resolve(layout, None).is_err());
    for seed in [0, u64::MAX] {
        let plan = mix.resolve(layout, Some(seed)).unwrap();
        assert_eq!(plan.seed, Some(seed));
        let table: Vec<_> = plan
            .steps
            .iter()
            .map(|s| (s.payload_bytes, s.weight.get()))
            .collect();
        assert_eq!(table, [(128, u32::MAX), (512, 2), (128, 1)]);
    }
    for input in ["128,512", "IMIX-bg"] {
        assert!(input
            .parse::<Imix>()
            .unwrap()
            .resolve(layout, Some(0))
            .is_err());
    }
}

#[test]
fn string_and_serde_use_the_same_grammar() {
    #[derive(serde::Deserialize)]
    struct Example {
        imix: Imix,
    }
    for (input, canonical) in [
        (" 128, 256 ", "128,256"),
        ("256 : 7, 128 : 2", "256:7,128:2"),
        ("IMIX - bbbgz", "IMIX-bbbgz"),
    ] {
        let example: Example = toml::from_str(&format!("imix = '{input}'")).unwrap();
        assert_eq!(example.imix, input.parse().unwrap());
        assert_eq!(example.imix.to_string(), canonical);
        assert_eq!(serde_json::to_value(example.imix).unwrap(), canonical);
    }
    for input in [
        "",
        " ",
        ",128",
        "128,",
        "128,,512",
        "128:0",
        "128:4294967296",
        "128:",
        ":2",
        "128:2:1",
        "128,512:1",
        "128:2,512",
        "128:-2",
        "128:1.5",
        "+128",
        "65536",
        "IMIX-",
        "IMIX-B",
        "IMIX-b z",
        "IMIX-k",
        "IMIX-ß",
    ] {
        assert!(input.parse::<Imix>().is_err(), "{input}");
        assert!(
            toml::from_str::<Example>(&format!("imix = '{input}'")).is_err(),
            "{input}"
        );
    }
}

#[test]
fn genome_uses_ethernet_bytes_and_rejects_undersized_frames() {
    // 14 Ethernet + 20 IPv4 + 8 UDP + 44 STAMP + 4 FCS.
    let err = resolve("IMIX-ba", Layout::default()).unwrap_err();
    assert!(
        err.contains("entry 2")
            && err.contains("64-byte Ethernet frame")
            && err.contains("minimum is 90"),
        "{err}"
    );
    let plan = resolve("IMIX-bcdefghij", Layout::default()).unwrap();
    for (step, frame) in plan
        .steps
        .iter()
        .zip([128, 256, 512, 1024, 1280, 1518, 2112, 9000, 16000])
    {
        assert_eq!(step.requested_bytes, frame);
        assert_eq!(usize::from(step.payload_bytes) + 46, frame);
    }
    let ipv6 = Layout {
        ipv6: true,
        ip_options: 8,
        vlan_tags: 2,
        ..Layout::default()
    };
    assert_eq!(resolve("IMIX-c", ipv6).unwrap().steps[0].payload_bytes, 174);
    assert!(resolve("256", ipv6).is_err());
    let signed = Layout {
        authenticated: true,
        sign_tlvs: true,
        ..ipv6
    };
    let err = resolve("IMIX-b", signed).unwrap_err();
    assert!(err.contains("minimum is 194"), "{err}");
}

#[test]
fn mtu_code_tracks_the_ip_budget_and_fixed_frames_never_shrink() {
    let mix: Imix = "IMIX-z".parse().unwrap();
    assert!(mix.resolve(Layout::default(), None).is_err());
    for (mtu, tags, frame, payload) in [(1500, 0, 1518, 1472), (1280, 1, 1302, 1252)] {
        let layout = Layout {
            ip_mtu: Some(mtu),
            vlan_tags: tags,
            ..Layout::default()
        };
        let plan = mix.resolve(layout, None).unwrap();
        assert_eq!(plan.steps[0].requested_bytes, frame);
        assert_eq!(plan.steps[0].payload_bytes, payload);
    }
    let link = Layout {
        ip_mtu: Some(1500),
        ..Layout::default()
    };
    let plan = resolve("IMIX-gz", link).unwrap();
    assert_eq!(plan.steps[0], plan.steps[1]);
    assert!(resolve("IMIX-h", link)
        .unwrap_err()
        .contains("maximum is 1518"));
    assert!(resolve("1473", link)
        .unwrap_err()
        .contains("maximum is 1472"));
    assert!(resolve(
        "IMIX-g",
        Layout {
            ip_mtu: Some(1499),
            ..link
        }
    )
    .is_err());
}

#[test]
fn narrow_routes_never_suggest_unreachable_padding() {
    let layout = Layout {
        ip_mtu: Some(74),
        ..Layout::default()
    };
    assert!(resolve("44", layout).is_ok());
    assert!(resolve("46", layout)
        .unwrap_err()
        .contains("only a size of 44 bytes"));
}

proptest::proptest! {
    #[test]
    fn mtu_genome_and_numeric_payload_agree(
        ipv6 in proptest::bool::ANY,
        authenticated in proptest::bool::ANY,
        sign_tlvs in proptest::bool::ANY,
        tags in 0u8..=2,
        mtu in 1280usize..=65535,
        headers in 0usize..=8,
    ) {
        let ip_options = 8 * headers;
        let layout = Layout { ipv6, ip_options, ip_mtu: Some(mtu), vlan_tags: tags,
                              authenticated, sign_tlvs, tlv_bytes: 8 };
        let frame = resolve("IMIX-z", layout).unwrap().steps[0];
        let size = mtu - if ipv6 { 48 } else { 28 } - ip_options;
        let payload = resolve(&size.to_string(), Layout { vlan_tags: 0, ..layout }).unwrap().steps[0];
        proptest::prop_assert_eq!(frame.requested_bytes, mtu + 18 + 4 * usize::from(tags));
        proptest::prop_assert_eq!(usize::from(frame.payload_bytes), size);
        proptest::prop_assert_eq!(frame.padding_bytes, payload.padding_bytes);
    }
}

#[test]
fn protocol_limits_and_impossible_layouts_fail_without_wrapping() {
    for (ipv6, options, max) in [(false, 0, 65507), (true, 0, 65527), (true, 16, 65511)] {
        let layout = Layout {
            ipv6,
            ip_options: options,
            ..Layout::default()
        };
        assert!(resolve(&max.to_string(), layout).is_ok());
        assert!(resolve(&(max + 1).to_string(), layout).is_err());
    }
    for layout in [
        Layout {
            ip_mtu: Some(70),
            ..Layout::default()
        },
        Layout {
            ip_options: usize::MAX,
            ..Layout::default()
        },
        Layout {
            tlv_bytes: usize::MAX,
            ..Layout::default()
        },
    ] {
        assert!(resolve("128", layout).is_err());
    }
    assert!(resolve(
        "IMIX-z",
        Layout {
            ip_mtu: Some(usize::MAX),
            ..Layout::default()
        }
    )
    .is_err());
}

#[test]
fn resolved_sizes_match_actual_signed_and_open_encoders() {
    let key = HmacKey::new(vec![0xab; 16]).unwrap();
    for (authenticated, sign_tlvs, base) in
        [(false, false, 44), (false, true, 44), (true, true, 112)]
    {
        for member in [false, true] {
            let layout = Layout {
                authenticated,
                sign_tlvs,
                tlv_bytes: if member { 8 } else { 0 },
                ..Layout::default()
            };
            let minimum = base + layout.tlv_bytes + if member && sign_tlvs { 20 } else { 0 };
            let padded = base + layout.tlv_bytes + 4 + if sign_tlvs { 20 } else { 0 };
            for size in base - 1..=padded + 3 {
                let result = resolve(&size.to_string(), layout);
                if size != minimum && size < padded {
                    assert!(result.is_err(), "{layout:?} size {size}");
                    continue;
                }
                let step = result.unwrap().steps[0];
                let mut tlvs = Vec::new();
                if member {
                    tlvs.push(MicroSessionIdTlv::new(1, 0).to_raw());
                }
                if let Some(len) = step.padding_bytes {
                    tlvs.push(ExtraPaddingTlv::new_zeros(usize::from(len)).to_raw());
                }
                let signer = (sign_tlvs && !tlvs.is_empty()).then_some(&key);
                let bytes = if authenticated {
                    build_auth_packet_with_tlvs(0, 1, 1, &key, None, &tlvs, signer)
                } else {
                    build_unauth_packet_with_tlvs(0, 1, 1, None, &tlvs, signer)
                };
                assert_eq!(bytes.len(), size, "{layout:?}");
            }
        }
    }
}

#[test]
fn weighted_selection_replays_by_ordinal_and_separates_streams() {
    let select = |seed, address: &str, ssid, member| {
        let mix: Imix = "128:7,512:3".parse().unwrap();
        let plan = mix.resolve(Layout::default(), Some(seed)).unwrap();
        Selector::new(&plan, address.parse().unwrap(), ssid, member).unwrap()
    };
    let target = "192.0.2.1:862";
    let selector = select(0, target, 9, 3);
    let prefix = |s: &Selector| (0..24).map(|i| s.index(i)).collect::<Vec<_>>();
    let expected = [
        1, 0, 0, 1, 1, 0, 0, 1, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    assert_eq!(prefix(&selector), expected);
    let count = (0..100_000).filter(|&i| selector.index(i) == 1).count();
    assert!((29_500..=30_500).contains(&count), "{count}");
    assert_eq!(prefix(&selector), expected);
    assert_eq!(prefix(&select(0, "[::ffff:192.0.2.1]:862", 9, 3)), expected);
    for other in [
        select(1, target, 9, 3),
        select(0, "192.0.2.2:862", 9, 3),
        select(0, "192.0.2.1:863", 9, 3),
        select(0, target, 10, 3),
        select(0, target, 9, 4),
    ] {
        assert_ne!(prefix(&other), expected);
    }
}

#[test]
fn live_route_change_only_resizes_genome_z() {
    let layout = Layout {
        ip_mtu: Some(1500),
        vlan_tags: 1,
        ..Layout::default()
    };
    let input: Imix = "IMIX-bgz".parse().unwrap();
    let plan = input.resolve(layout, None).unwrap();
    let step = |i, mtu| input.at_mtu(layout, i, plan.steps[i], mtu);
    assert_eq!(step(0, 1280).unwrap(), plan.steps[0]);
    assert!(step(1, 1280).unwrap_err().contains("maximum"));
    assert_eq!(step(1, 1600).unwrap(), plan.steps[1]);
    for mtu in [1280, 9000, 1500] {
        let z = step(2, mtu).unwrap();
        assert_eq!(z.requested_bytes, mtu + 22);
        assert_eq!(usize::from(z.payload_bytes), mtu - 28);
    }
    assert!(step(2, 73).is_err());
}
