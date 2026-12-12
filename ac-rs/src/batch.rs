//! Draft-only AP edits. Resolve both sides through the same plan used on the wire.
use crate::{config::Config, profiles::Device};
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Batch {
    pub config: Config,
    macs: Vec<String>,
    group: Option<String>,
    prefix: Option<String>,
    #[serde(default)]
    inherit_radios: bool,
    #[serde(default)]
    services: Services,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Services {
    #[default]
    Keep,
    Inherit,
    Set(Vec<u32>),
}

fn summary(config: &Config, mac: &str) -> Value {
    let plan = config.plan(mac);
    let bindings = plan.bindings();
    let radios:Vec<_>=plan.radios.iter().map(|r|{
        let ssids:Vec<_>=config.services.iter().filter(|s|bindings.iter().any(|(radio,id,_)| *radio==r.id && u32::from(*id)==s.id)).map(|s|&s.ssid).collect();
        json!({"id":r.id,"band":r.band,"enabled":r.enabled,"channel":r.channel,"width":r.width,"power":r.tx_power_dbm,"ssids":ssids})
    }).collect();
    json!({"radios":radios,"empty":bindings.is_empty()})
}

impl Batch {
    pub fn preview(mut self) -> Result<Value, String> {
        if self.macs.is_empty() || self.macs.len() > 256 {
            return Err("每次请选择 1 至 256 台 AP".into());
        }
        self.macs.sort();
        if self.macs.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err("选择的 AP 重复".into());
        }
        if let Some(e) = self.config.problems().first() {
            return Err(e.clone());
        }
        if self.prefix.as_ref().is_some_and(|s| s.trim().is_empty()) {
            return Err("请填写别名前缀".into());
        }
        let mut draft = self.config.clone();
        let mut changes = Vec::new();
        for (i, mac) in self.macs.iter().enumerate() {
            let original = self.config.devices.iter().find(|d| d.mac == *mac);
            let mut device = original.cloned().unwrap_or_else(|| Device {
                mac: mac.clone(),
                ..Default::default()
            });
            if let Some(group) = &self.group {
                device.group = group.clone();
            }
            if let Some(prefix) = &self.prefix {
                device.name = format!("{}{:02}", prefix.trim(), i + 1);
            }
            if self.inherit_radios {
                device.policy.radios.clear();
            }
            match &self.services {
                Services::Keep => {}
                Services::Inherit => device.policy.services = None,
                Services::Set(ids) => device.policy.services = Some(ids.clone()),
            }
            if original == Some(&device) {
                continue;
            }
            if let Some(item) = draft.devices.iter_mut().find(|d| d.mac == *mac) {
                *item = device.clone();
            } else {
                draft.devices.push(device.clone());
            }
            changes.push((original, device));
        }
        if let Some(e) = draft.problems().first() {
            return Err(e.clone());
        }
        if changes.is_empty() {
            return Err("所选 AP 的配置没有变化".into());
        }
        let rows:Vec<_>=changes.iter().map(|(original,d)|json!({
            "device":d,"original":original,"before":summary(&self.config,&d.mac),"after":summary(&draft,&d.mac)
        })).collect();
        Ok(json!({"rows":rows,"devices":draft.devices}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const A: &str = "02:00:00:00:00:01";
    const B: &str = "02:00:00:00:00:02";
    fn input() -> Value {
        json!({"config":{"groups":[{"name":"east","policy":{"services":[],"radios":[{"id":1,"channel":11}]}}],
              "devices":[{"mac":A,"name":"desk","policy":{"services":[1],"radios":[{"id":1,"channel":6}]}},{"mac":B,"name":"lobby"}]},
              "macs":[A],"group":"east"})
    }
    fn run(v: Value) -> Result<Value, String> {
        serde_json::from_value::<Batch>(v).unwrap().preview()
    }
    #[test]
    fn preserves_overrides_and_unselected() {
        let result = run(input()).unwrap();
        assert_eq!(result["devices"][1]["name"], "lobby");
        assert_eq!(result["devices"][1]["group"], "");
        assert_eq!(result["rows"][0]["after"]["radios"][0]["channel"], 6);
        assert_eq!(result["rows"][0]["after"]["empty"], false);
        assert!(!result.to_string().contains("Change-Me-WLAN-Key-0001"));
    }
    #[test]
    fn inherit_and_stable_names() {
        let mut v = input();
        v["services"] = json!("inherit");
        v["inherit_radios"] = json!(true);
        v["prefix"] = json!("前台");
        v["macs"] = json!([B, A]);
        let result = run(v).unwrap();
        assert_eq!(result["devices"][0]["name"], "前台01");
        assert_eq!(result["rows"][0]["after"]["radios"][0]["channel"], 11);
        assert_eq!(result["rows"][0]["after"]["empty"], true);
    }
    #[test]
    fn rejects_invalid_batch_as_a_whole() {
        for (key, value) in [
            ("macs", json!([A, A])),
            ("macs", json!([A, "invalid"])),
            ("group", json!("missing")),
            ("services", json!({"set":[99]})),
            ("macs", json!([])),
        ] {
            let mut v = input();
            v[key] = value;
            assert!(run(v).is_err());
        }
    }
    #[test]
    fn new_ap_and_explicit_service_list() {
        let mut v = input();
        v["macs"] = json!(["02:00:00:00:00:03"]);
        v["services"] = json!({"set":[1]});
        let result = run(v).unwrap();
        assert_eq!(result["devices"].as_array().unwrap().len(), 3);
        assert_eq!(result["rows"][0]["after"]["empty"], false);
    }
}
