//! Turning `[[firewall.inbound]]` / `[[firewall.outbound]]` entries into
//! [`Rule`]s, with the consistency checks serde cannot do.

use super::{FirewallError, PORT_ANY, PORT_FRAGMENT, PROTO_ANY, Rule};
use crate::config::{FirewallProto, FirewallRuleConfig, PortRange};
use crate::packet::{IP_PROTOCOL_ICMP, IP_PROTOCOL_TCP, IP_PROTOCOL_UDP};

/// Anything rules can be added to; tests use a recorder.
pub trait RuleSink {
    fn add_rule(&mut self, rule: &Rule) -> Result<(), FirewallError>;
}

/// `[a b]`, as written into the hashed rule string.
pub(crate) fn fmt_list(v: &[String]) -> String {
    format!("[{}]", v.join(" "))
}

pub(crate) fn port_bounds(p: PortRange) -> (i32, i32) {
    match p {
        PortRange::Any => (PORT_ANY, PORT_ANY),
        PortRange::Fragment => (PORT_FRAGMENT, PORT_FRAGMENT),
        PortRange::Range { start, end } => (start as i32, end as i32),
    }
}

fn non_empty(s: &Option<String>) -> Option<&str> {
    s.as_deref().filter(|s| !s.is_empty())
}

/// A warning when a wildcard makes another selector of the rule pointless.
pub(crate) fn sanity(r: &FirewallRuleConfig, groups: &[String]) -> Result<(), String> {
    let host = non_empty(&r.host);
    let cidr = r.cidr;
    if groups.is_empty() && host.is_none() && cidr.is_none() {
        return Ok(());
    }
    let list = fmt_list(groups);
    let groups_has_any = groups.iter().any(|g| g == "any");
    if groups_has_any && groups.len() > 1 {
        return Err(format!(
            "groups {list} contains \"any\"; the other groups are ignored"
        ));
    }
    if host == Some("any") {
        if !groups.is_empty() {
            return Err(format!(
                "groups are {list}, but host = \"any\" matches any host regardless of groups"
            ));
        }
        if let Some(c) = cidr {
            return Err(format!(
                "cidr is {c}, but host = \"any\" matches any host regardless of cidr"
            ));
        }
    }
    if groups_has_any {
        if let Some(h) = host.filter(|h| *h != "any") {
            return Err(format!(
                "groups {list} contains \"any\"; host {h} is ignored"
            ));
        }
        if let Some(c) = cidr {
            return Err(format!(
                "groups {list} contains \"any\"; cidr {c} is ignored"
            ));
        }
    }
    Ok(())
}

pub(crate) fn build_rule(inbound: bool, r: &FirewallRuleConfig) -> Result<Rule, String> {
    let groups = r.groups.clone();
    if non_empty(&r.host).is_none()
        && groups.is_empty()
        && r.cidr.is_none()
        && r.local_cidr.is_none()
        && non_empty(&r.ca_sha).is_none()
    {
        return Err("at least one of host, groups, cidr, local_cidr or ca_sha must be set".into());
    }
    let (proto, (start_port, end_port)) = match r.proto {
        FirewallProto::Icmp => {
            if let Some(p) = r.port {
                tracing::warn!(port = %p, "ignoring port specification for ICMP firewall rule");
            }
            (IP_PROTOCOL_ICMP, (PORT_ANY, PORT_ANY))
        }
        proto => {
            let port = r.port.ok_or("port is required unless proto is \"icmp\"")?;
            let p = match proto {
                FirewallProto::Tcp => IP_PROTOCOL_TCP,
                FirewallProto::Udp => IP_PROTOCOL_UDP,
                _ => PROTO_ANY,
            };
            (p, port_bounds(port))
        }
    };
    let s = |v: &Option<String>| non_empty(v).unwrap_or_default().to_string();
    Ok(Rule {
        incoming: inbound,
        proto,
        start_port,
        end_port,
        groups,
        host: s(&r.host),
        cidr: r.cidr.map(|c| c.to_string()).unwrap_or_default(),
        local_cidr: r.local_cidr.map(|c| c.to_string()).unwrap_or_default(),
        ca_sha: s(&r.ca_sha),
    })
}

/// Feeds each rule to `sink`. Errors name the rule, e.g. `firewall.inbound[2]: ...`.
pub fn add_rules(
    inbound: bool,
    rules: &[FirewallRuleConfig],
    sink: &mut impl RuleSink,
) -> Result<(), FirewallError> {
    let table = if inbound {
        "firewall.inbound"
    } else {
        "firewall.outbound"
    };
    for (i, r) in rules.iter().enumerate() {
        let err = |e: &dyn std::fmt::Display| FirewallError::Config(format!("{table}[{i}]: {e}"));
        let rule = build_rule(inbound, r).map_err(|e| err(&e))?;
        if let Err(warning) = sanity(r, &rule.groups) {
            tracing::warn!(table, rule = i, %warning, "firewall rule sanity check");
        }
        sink.add_rule(&rule).map_err(|e| err(&e))?;
    }
    Ok(())
}
