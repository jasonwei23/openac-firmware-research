use crate::config::{format_mac, parse_mac, Config, Radio, WidthPolicy};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tuning {
    pub id: u8,
    pub channel: Option<u16>,
    pub tx_power_dbm: Option<i8>,
    /// `None` inherits. `Some(Auto)` is an explicit override that currently
    /// resolves to the same automatic policy but is kept for the validated
    /// fixed-width work.
    pub width: Option<WidthPolicy>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    pub radios: Vec<Tuning>,
    // None inherits. An explicitly empty list suppresses every WLAN.
    pub services: Option<Vec<u32>>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Group {
    pub name: String,
    #[serde(default)]
    pub policy: Policy,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Device {
    pub mac: String,
    pub name: String,
    pub group: String,
    pub policy: Policy,
}

impl Plan<'_> {
    /// Every (radio, wlan id, content signature) this AP is being given. The
    /// engine keeps the last set per AP so that a service whose settings have
    /// changed is removed before it is added again: an AP that already holds an
    /// id acknowledges the add and keeps the old SSID and key.
    pub fn bindings(&self) -> Vec<(u8, u8, u64)> {
        let mut out = Vec::new();
        for service in self.config.services.iter().filter(|service| service.enabled) {
            if self.services.is_some_and(|ids| !ids.contains(&service.id)) {
                continue;
            }
            for radio in &self.radios {
                let wanted =
                    (radio.band == "5g" && service.band_5g) || (radio.band != "5g" && service.band_2g);
                if !wanted || !radio.enabled {
                    continue;
                }
                out.push((
                    radio.id,
                    service.id as u8,
                    crate::wire::service_signature(service),
                ));
            }
        }
        out
    }
}

pub struct Plan<'a> {
    pub config: &'a Config,
    pub radios: Vec<Radio>,
    pub services: Option<&'a [u32]>,
}

impl Config {
    pub fn plan(&self, mac: &str) -> Plan<'_> {
        let mut plan = Plan {
            config: self,
            radios: self.radios.clone(),
            services: None,
        };
        if let Some(device) = self.devices.iter().find(|d| d.mac == mac) {
            let group = self.groups.iter().find(|g| g.name == device.group);
            for policy in group.map(|g| &g.policy).into_iter().chain([&device.policy]) {
                if let Some(ids) = &policy.services {
                    plan.services = Some(ids);
                }
                for tuning in &policy.radios {
                    if let Some(r) = plan.radios.iter_mut().find(|r| r.id == tuning.id) {
                        if let Some(c) = tuning.channel {
                            r.channel = c;
                        }
                        if let Some(p) = tuning.tx_power_dbm {
                            r.tx_power_dbm = p;
                        }
                        if let Some(w) = tuning.width {
                            r.width = w;
                        }
                    }
                }
            }
        }
        plan
    }

    pub fn validate_profiles(&self, errors: &mut Vec<String>) {
        let mut groups = HashSet::new();
        for g in &self.groups {
            if g.name.trim().is_empty()
                || g.name.trim() != g.name
                || g.name.len() > 64
                || !groups.insert(&g.name)
            {
                errors.push(format!("分组名称无效或重复：{}", g.name));
            }
        }
        let mut macs = HashSet::new();
        for d in &self.devices {
            if !parse_mac(&d.mac)
                .is_ok_and(|raw| format_mac(&raw) == d.mac && raw != [0; 6] && raw[0] & 1 == 0)
                || !macs.insert(&d.mac)
            {
                errors.push(format!("AP MAC 无效或重复，请使用小写冒号格式：{}", d.mac));
            }
            if !d.group.is_empty() && !groups.contains(&d.group) {
                errors.push(format!("{} 引用了不存在的分组 {}", d.mac, d.group));
            }
            if d.name.len() > 64 {
                errors.push("AP 名称最多 64 字节".into());
            }
        }
        for (label, policy) in self
            .groups
            .iter()
            .map(|g| (&g.name, &g.policy))
            .chain(self.devices.iter().map(|d| (&d.mac, &d.policy)))
        {
            let mut seen = HashSet::new();
            for t in &policy.radios {
                if !seen.insert(t.id)
                    || !self.radios.iter().any(|r| {
                        r.id == t.id
                            && t.channel
                                .is_none_or(|c| crate::config::valid_channel(&r.band, c))
                    })
                    || t.tx_power_dbm.is_some_and(|p| !(1..=30).contains(&p))
                {
                    errors.push(format!("{label} 射频 {} 重复或参数无效", t.id));
                }
            }
            if let Some(ids) = &policy.services {
                let mut unique = HashSet::new();
                if ids
                    .iter()
                    .any(|id| !unique.insert(id) || self.service(*id).is_none())
                {
                    errors.push(format!("{label} 的无线服务重复或不存在"));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    pub fn sample() -> Config {
        serde_json::from_value(json!({
            "groups":[{"name":"east","policy":{"services":[],"radios":[{"id":1,"channel":11,"tx_power_dbm":14,"width":"auto"}]}}],
            "devices":[{"mac":"02:00:00:00:00:01","group":"east","policy":{"radios":[{"id":1,"tx_power_dbm":16}]}}]
        })).unwrap()
    }
    #[test]
    fn layered_and_isolated() {
        let c = sample();
        assert!(c.problems().is_empty());
        let p = c.plan(&c.devices[0].mac);
        assert_eq!((p.radios[0].channel, p.radios[0].tx_power_dbm), (11, 16));
        assert_eq!(p.radios[0].width, WidthPolicy::Auto);
        assert_eq!(p.services, Some(&[][..]));
        assert_eq!(c.plan("other").services, None);
        assert_eq!(c.plan("other").radios[0].channel, c.radios[0].channel);
    }
    #[test]
    fn reject_bad_profiles() {
        let mut c = sample();
        c.devices.push(c.devices[0].clone());
        c.devices[0].group = "missing".into();
        c.groups[0].policy.services = Some(vec![999]);
        c.groups[0].policy.radios[0].channel = Some(36);
        assert!(c.problems().len() >= 4);
    }
}
