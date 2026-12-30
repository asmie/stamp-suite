//! Shared offline and live IMIX layout resolution.
use super::setup;
use crate::{
    configuration::{Configuration, TlvHmacMode},
    imix::{Imix, Layout, Plan, Selector, Step},
    tlv::RawTlv,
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

struct Resolved {
    layout: Layout,
    plan: Plan,
}

struct Plans {
    normal: Resolved,
    report: Option<Resolved>,
}

fn resolve(
    conf: &Configuration,
    imix: &Imix,
    ip_mtu: usize,
    tlvs: &[RawTlv],
    burst: bool,
    sign_tlvs: bool,
) -> Result<Plans, StartupError> {
    let (ipv6, ip_options) = setup::ip_headers(conf)?;
    let overflow = || StartupError::config("IMIX probe TLV length overflow");
    let static_bytes = crate::sizing::tlv_bytes(tlvs).ok_or_else(overflow)?;
    let resolve_layout = |access_report| {
        let (dynamic, _) = setup::dynamic_tlv_bytes(conf, access_report, burst);
        let layout = Layout {
            ipv6,
            ip_options,
            ip_mtu: Some(ip_mtu),
            vlan_tags: conf.imix_vlan_tags.unwrap_or_default(),
            authenticated: conf.auth_mode.is_authenticated(),
            tlv_bytes: static_bytes.checked_add(dynamic).ok_or_else(overflow)?,
            sign_tlvs,
        };
        let plan = imix.resolve(layout, conf.imix_seed).map_err(|error| {
            let report = if access_report {
                " with Access Report"
            } else {
                ""
            };
            StartupError::config(format!("{}{report}: {error}", conf.remote_ip()))
        })?;
        Ok::<_, StartupError>(Resolved { layout, plan })
    };
    Ok(Plans {
        normal: resolve_layout(false)?,
        report: conf
            .access_report
            .map(|_| resolve_layout(true))
            .transpose()?,
    })
}

pub(super) struct Live {
    input: Imix,
    selector: Selector,
    plans: Plans,
}

impl Live {
    pub(super) fn new(
        conf: &Configuration,
        imix: &Imix,
        ip_mtu: usize,
        tlvs: &[RawTlv],
        burst: bool,
        sign_tlvs: bool,
    ) -> Result<Self, StartupError> {
        let plans = resolve(conf, imix, ip_mtu, tlvs, burst, sign_tlvs)?;
        let selector = Selector::new(
            &plans.normal.plan,
            conf.remote_socket_addr(),
            conf.ssid.unwrap_or_default(),
            conf.micro_session_id.unwrap_or_default(),
        )
        .map_err(StartupError::config)?;
        Ok(Self {
            input: imix.clone(),
            selector,
            plans,
        })
    }

    pub(super) fn step(
        &self,
        ordinal: u64,
        report: bool,
        mtu: Option<usize>,
    ) -> Result<Step, StartupError> {
        let mtu = mtu.ok_or_else(|| StartupError::config("Cannot read the route MTU for IMIX"))?;
        let index = self.selector.index(ordinal);
        let resolved = self
            .plans
            .report
            .as_ref()
            .filter(|_| report)
            .unwrap_or(&self.plans.normal);
        self.input
            .at_mtu(resolved.layout, index, resolved.plan.steps[index], mtu)
            .map_err(StartupError::config)
    }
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
        let burst = target.reflected_control_count > 1;
        let (tlvs, _) = setup::static_tlvs(&target, burst)?;
        let sign_tlvs = target.key_source().is_configured() && target.tlv_hmac != TlvHmacMode::Off;
        let plans = resolve(&target, imix, ip_mtu as usize, &tlvs, burst, sign_tlvs)?;
        layouts.push(ProbeLayout {
            targets: targets.clone(),
            access_report: false,
            plan: plans.normal.plan,
        });
        if let Some(report) = plans.report {
            layouts.push(ProbeLayout {
                targets,
                access_report: true,
                plan: report.plan,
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
