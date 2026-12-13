//! Hardwired self-lockout immunity for operator loopback and Tailscale CGNAT meshes.

use std::net::IpAddr;

use ipnet::IpNet;

/// Networks that automated defense MUST NEVER ban, drop, or shunt into a decoy node.
///
/// Anomalies originating from protected networks still emit high-visibility
/// `PROTECTED_RANGE_ANOMALY` alerts without severing operator custody.
#[derive(Debug, Clone)]
pub struct ProtectedNetworks {
    cidrs: Vec<IpNet>,
}

impl Default for ProtectedNetworks {
    fn default() -> Self {
        let defaults = [
            "127.0.0.0/8",     // IPv4 loopback
            "::1/128",         // IPv6 loopback
            "100.64.0.0/10",   // Tailscale CGNAT mesh (RFC 6598)
            "fd7a:115c:a1e0::/48", // Tailscale IPv6 ULA prefix
        ];
        let cidrs = defaults
            .iter()
            .filter_map(|s| s.parse::<IpNet>().ok())
            .collect();
        Self { cidrs }
    }
}

impl ProtectedNetworks {
    /// Construct default protected networks plus optional extra operator CIDRs.
    pub fn with_extra_cidrs(extra: &[String]) -> Self {
        let mut me = Self::default();
        for raw in extra {
            if let Ok(net) = raw.trim().parse::<IpNet>() {
                me.cidrs.push(net);
            } else if let Ok(ip) = raw.trim().parse::<IpAddr>() {
                me.cidrs.push(IpNet::from(ip));
            }
        }
        me
    }

    /// Returns `true` if `ip` is immune to automated quarantine/shunting/drops.
    pub fn is_protected(&self, ip: IpAddr) -> bool {
        let canonical = match ip {
            IpAddr::V6(v6) => v6
                .to_ipv4_mapped()
                .map(IpAddr::V4)
                .unwrap_or(IpAddr::V6(v6)),
            v4 => v4,
        };
        self.cidrs.iter().any(|net| net.contains(&canonical))
    }

    /// Parse string IP and check protection (unparseable strings return `false`).
    pub fn is_protected_str(&self, raw_ip: &str) -> bool {
        raw_ip
            .trim()
            .parse::<IpAddr>()
            .map(|ip| self.is_protected(ip))
            .unwrap_or(false)
    }

    pub fn cidrs(&self) -> &[IpNet] {
        &self.cidrs
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_and_tailscale_are_always_protected() {
        let net = ProtectedNetworks::default();
        assert!(net.is_protected_str("127.0.0.1"));
        assert!(net.is_protected_str("127.0.5.9"));
        assert!(net.is_protected_str("::1"));
        assert!(net.is_protected_str("::ffff:127.0.0.1"));
        assert!(net.is_protected_str("100.88.42.19"));
        assert!(net.is_protected_str("fd7a:115c:a1e0::1"));
        assert!(!net.is_protected_str("203.0.113.45"));
        assert!(!net.is_protected_str("8.8.8.8"));
    }
}
