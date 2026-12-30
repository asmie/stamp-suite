//! Offline probe sizing uses the same TLV templates as sender startup.
use super::setup;
use crate::{
    configuration::{Configuration, TlvHmacMode},
    imix::{Imix, Layout, Plan},
    StartupError,
};
use serde::Serialize;
use std::{collections::BTreeMap, net::IpAddr};

#[derive(Serialize)]
struct Report<'a> {
    imix: &'a Imix,
    ip_mtu: u32,
    vlan_tags: u8,
    layouts: Vec<ProbeLayout>,
}

#[derive(Serialize)]
struct ProbeLayout {
    targets: Vec<IpAddr>,
    access_report: bool,
    #[serde(flatten)]
    plan: Plan,
}

/// Check every requested probe size without opening sockets or reading keys.
/// Targets sharing a wire layout share one plan, even for long sequences.
///
/// # Errors
/// Returns an error if the configuration or any probe layout is invalid.
pub fn check_imix(conf: &Configuration) -> Result<impl Serialize + '_, StartupError> {
    conf.validate().map_err(StartupError::config)?;
    let imix = conf
        .imix
        .as_ref()
        .ok_or_else(|| StartupError::config("Missing IMIX distribution"))?;
    let ip_mtu = conf
        .check_imix
        .ok_or_else(|| StartupError::config("Missing IMIX IP MTU"))?
        .get();
    let vlan_tags = conf.imix_vlan_tags.unwrap_or_default();
    let mut layouts = Vec::new();

    // Header reflection uses the configured family. The path budget uses
    // the canonical address, which can differ for IPv4-mapped IPv6.
    let mut groups = BTreeMap::<_, Vec<IpAddr>>::new();
    for &addr in &conf.remote_addr {
        groups
            .entry((addr.is_ipv6(), addr.to_canonical().is_ipv6()))
            .or_default()
            .push(addr);
    }
    let mut target = conf.clone();
    if target.lag_members.is_some() {
        // Every member has the same size ID TLV. No inventory lookup is needed.
        target.micro_session_id = Some(1);
    }
    for targets in groups.into_values() {
        target.remote_addr = vec![targets[0]];
        let (ipv6, ip_options) = setup::ip_headers(&target)?;
        let burst = target.reflected_control_count > 1;
        let (tlvs, _) = setup::static_tlvs(&target, burst)?;
        let static_bytes = crate::sizing::tlv_bytes(&tlvs)
            .ok_or_else(|| StartupError::config("IMIX probe TLV length overflow"))?;
        for access_report in [false, true] {
            if access_report && target.access_report.is_none() {
                continue;
            }
            let (dynamic, _) = setup::dynamic_tlv_bytes(&target, access_report, burst);
            let layout = Layout {
                ipv6,
                ip_options,
                ip_mtu: Some(ip_mtu as usize),
                vlan_tags,
                authenticated: target.auth_mode.is_authenticated(),
                tlv_bytes: static_bytes
                    .checked_add(dynamic)
                    .ok_or_else(|| StartupError::config("IMIX probe TLV length overflow"))?,
                sign_tlvs: target.key_source().is_configured()
                    && target.tlv_hmac != TlvHmacMode::Off,
            };
            let plan = imix.resolve(layout, conf.imix_seed).map_err(|error| {
                let report = if access_report {
                    " with Access Report"
                } else {
                    ""
                };
                StartupError::config(format!("{}{report}: {error}", targets[0]))
            })?;
            layouts.push(ProbeLayout {
                targets: targets.clone(),
                access_report,
                plan,
            });
        }
    }
    Ok(Report {
        imix,
        ip_mtu,
        vlan_tags,
        layouts,
    })
}
