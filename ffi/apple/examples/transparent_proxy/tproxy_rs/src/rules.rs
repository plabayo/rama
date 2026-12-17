//! Session-only rules for the container's network rule editor.
use super::{
    Bytes, TransparentProxyConfig, TransparentProxyNetworkRule as Rule,
    TransparentProxyRuleProtocol as Protocol, TransparentProxyServiceContext,
};
use rama::net::address::ip::ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::{net::IpAddr, sync::Arc};
use tokio::sync::Mutex;

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Row {
    exclude: bool,
    transport: String,
    network: String,
    port: String,
}

impl From<&Rule> for Row {
    fn from(rule: &Rule) -> Self {
        let network = match (rule.remote_network(), rule.remote_prefix()) {
            (Some(host), Some(bits)) => format!("{host}/{bits}"),
            (Some(host), None) => host.to_string(),
            _ => "*".to_owned(),
        };
        Self {
            network,
            exclude: rule.exclude(),
            transport: match rule.protocol() {
                Protocol::Any => "Any",
                Protocol::Tcp => "TCP",
                Protocol::Udp => "UDP",
            }
            .to_owned(),
            port: rule
                .remote_port()
                .map(|port| port.to_string())
                .unwrap_or_default(),
        }
    }
}

impl Row {
    fn build(&self) -> Result<Rule, &'static str> {
        let protocol = match self.transport.as_str() {
            "Any" => Protocol::Any,
            "TCP" => Protocol::Tcp,
            "UDP" => Protocol::Udp,
            _ => return Err("Choose TCP, UDP or Any."),
        };
        let mut rule = Rule::any()
            .with_protocol(protocol)
            .with_exclude(self.exclude);
        let network = self.network.trim();
        if network != "*" {
            let net = network
                .parse::<IpNet>()
                .or_else(|_| network.parse::<IpAddr>().map(IpNet::from))
                .map_err(|_err| "Enter an IP address, CIDR network or * for any destination.")?;
            if net.network() != net.addr() {
                return Err("Use the network address for this prefix.");
            }
            rule = rule.remote_net(net);
        }
        let port = self.port.trim();
        if !port.is_empty() {
            let port = port
                .parse::<u16>()
                .ok()
                .filter(|n| *n != 0 && *n != 53)
                .ok_or("Use a port from 1 to 65535 except 53, or leave it empty.")?;
            rule = rule.with_remote_port(port);
        }
        Ok(rule)
    }
}

pub(super) struct Editor {
    ctx: TransparentProxyServiceContext,
    config: TransparentProxyConfig,
    startup: Vec<Row>,
    current: Arc<Mutex<Option<Vec<Row>>>>,
}

#[derive(Serialize)]
struct Snapshot<'a> {
    rules: &'a [Row],
    startup: &'a [Row],
}

fn error(message: impl std::fmt::Display) -> Option<Bytes> {
    #[derive(Serialize)]
    struct ErrorReply {
        error: String,
    }

    serde_json::to_vec(&ErrorReply {
        error: message.to_string(),
    })
    .ok()
    .map(Bytes::from)
}

impl Editor {
    pub(super) fn new(ctx: TransparentProxyServiceContext, config: TransparentProxyConfig) -> Self {
        Self {
            ctx,
            startup: config.rules().iter().map(Row::from).collect(),
            config,
            current: Arc::default(),
        }
    }

    pub(super) fn startup_config(&self) -> &TransparentProxyConfig {
        &self.config
    }

    pub(super) fn snapshot(&self) -> Option<Bytes> {
        let Ok(current) = self.current.try_lock() else {
            return error("An update is pending. Reload in a moment.");
        };
        serde_json::to_vec(&Snapshot {
            rules: current.as_deref().unwrap_or(&self.startup),
            startup: &self.startup,
        })
        .ok()
        .map(Bytes::from)
    }

    pub(super) async fn replace(&self, rows: Vec<Row>) -> Option<Bytes> {
        let mut rules = Vec::with_capacity(rows.len());
        for (index, row) in rows.iter().enumerate() {
            match row.build() {
                Ok(rule) => rules.push(rule),
                Err(message) => return error(format!("Rule {}: {message}", index + 1)),
            }
        }
        if !rules.iter().any(|rule| !rule.exclude()) {
            return error("Keep at least one include rule.");
        }
        let Ok(mut current) = self.current.clone().try_lock_owned() else {
            return error("An update is already pending.");
        };
        let ctx = self.ctx.clone();
        let scope = ctx.scope.try_hold().ok()?;
        // A message deadline can expire before Apple completes. Keep the
        // snapshot in sync even when the caller is no longer waiting.
        let result = scope
            .spawn_task_to_completion(async move {
                ctx.replace_network_rules(rules).await?;
                *current = Some(rows);
                Ok::<_, std::io::Error>(())
            })
            .await
            .ok()?;
        match result {
            Ok(()) => self.snapshot(),
            Err(err) => error(err),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_keeps_defaults_separate_from_edits() {
        let startup = [Row::from(&Rule::any())];
        let rules = [Row::from(&Rule::any().with_protocol(Protocol::Tcp))];
        let reply = serde_json::to_value(Snapshot {
            rules: &rules,
            startup: &startup,
        })
        .unwrap();
        assert_eq!(reply["rules"][0]["transport"], "TCP");
        assert_eq!(reply["startup"][0]["transport"], "Any");
    }

    #[test]
    fn editor_validates_destinations_and_ports() {
        let mut row = Row::from(&Rule::any().with_protocol(Protocol::Udp).excluded());
        for network in ["*", "192.0.2.1", "2001:db8::/32", "10.0.0.0/8"] {
            row.network = network.to_owned();
            let rule = row.build().unwrap();
            assert!(rule.exclude());
            assert_eq!(rule.protocol(), Protocol::Udp);
        }
        for network in ["", "invalid", "192.0.2.1/24", "::/129"] {
            row.network = network.to_owned();
            assert!(row.build().is_err());
        }
        row.network = "*".to_owned();
        for port in ["0", "53", "65536", "abc"] {
            row.port = port.to_owned();
            assert!(row.build().is_err());
        }
    }
}
