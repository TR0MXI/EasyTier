use std::fmt::Display;

include!(concat!(env!("OUT_DIR"), "/acl.rs"));
include!(concat!(env!("OUT_DIR"), "/acl.serde.rs"));

/// A single ACL port or an inclusive range of transport ports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AclPortRange {
    start: u16,
    end: u16,
}

#[derive(Debug, thiserror::Error)]
pub enum AclPortRangeError {
    #[error("Invalid port number: {0}")]
    InvalidPort(#[from] std::num::ParseIntError),
    #[error("Start port must be <= end port")]
    Reversed,
}

impl AclPortRange {
    fn parse_with(
        value: &str,
        parse_port: impl Fn(&str) -> Result<u16, std::num::ParseIntError>,
    ) -> Result<Self, AclPortRangeError> {
        let (start, end) = match value.split_once('-') {
            Some((start, end)) => (parse_port(start)?, parse_port(end)?),
            None => {
                let port = parse_port(value)?;
                (port, port)
            }
        };
        if start > end {
            return Err(AclPortRangeError::Reversed);
        }
        Ok(Self { start, end })
    }

    pub fn start(self) -> u16 {
        self.start
    }

    pub fn end(self) -> u16 {
        self.end
    }

    /// Port lists in raw ACL rules allow whitespace around either endpoint.
    pub fn parse_rule_port(value: &str) -> Result<Self, AclPortRangeError> {
        Self::parse_with(value, |s| s.trim().parse())
    }

    pub fn contains(self, port: u16) -> bool {
        (self.start..=self.end).contains(&port)
    }
}

impl std::str::FromStr for AclPortRange {
    type Err = AclPortRangeError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse_with(value, str::parse)
    }
}

impl Acl {
    pub fn is_empty(&self) -> bool {
        self.acl_v1.as_ref().map(|v1| v1.is_empty()).unwrap_or(true)
    }
}

impl AclV1 {
    pub fn is_empty(&self) -> bool {
        let has_chains = !self.chains.is_empty();
        let has_groups = self.group.as_ref().map(|g| !g.is_empty()).unwrap_or(false);
        !has_chains && !has_groups
    }
}

impl GroupInfo {
    pub fn is_empty(&self) -> bool {
        self.declares.is_empty() && self.members.is_empty()
    }
}

#[cfg(feature = "api")]
impl Display for ConnTrackEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let src = self
            .src_addr
            .as_ref()
            .map(|a| a.to_string())
            .unwrap_or_else(|| "-".to_string());
        let dst = self
            .dst_addr
            .as_ref()
            .map(|a| a.to_string())
            .unwrap_or_else(|| "-".to_string());
        let last_seen = chrono::DateTime::<chrono::Utc>::from_timestamp(self.last_seen as i64, 0)
            .unwrap()
            .with_timezone(&chrono::Local);
        let created_at = chrono::DateTime::<chrono::Utc>::from_timestamp(self.created_at as i64, 0)
            .unwrap()
            .with_timezone(&chrono::Local);
        write!(
            f,
            "[src: {}, dst: {}, proto: {:?}, state: {:?}, pkts: {}, bytes: {}, created: {}, last_seen: {}]",
            src,
            dst,
            Protocol::try_from(self.protocol).unwrap_or(Protocol::Unspecified),
            ConnState::try_from(self.state).unwrap_or(ConnState::Invalid),
            self.packet_count,
            self.byte_count,
            created_at,
            last_seen
        )
    }
}

impl Display for Rule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "[name: '{}', prio: {}, action: {:?}, enabled: {}, proto: {:?}, ports: {:?}, src_ports: {:?}, src_ips: {:?}, dst_ips: {:?}, stateful: {}, rate: {}, burst: {}]",
            self.name,
            self.priority,
            Action::try_from(self.action).unwrap_or(Action::Noop),
            self.enabled,
            Protocol::try_from(self.protocol).unwrap_or(Protocol::Unspecified),
            self.ports,
            self.source_ports,
            self.source_ips,
            self.destination_ips,
            self.stateful,
            self.rate_limit,
            self.burst_limit
        )
    }
}

impl Display for StatItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "[pkts: {}, bytes: {}]",
            self.packet_count, self.byte_count
        )
    }
}

#[cfg(feature = "api")]
impl Display for AclStats {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writeln!(f, "AclStats:")?;
        writeln!(f, "  Global:")?;
        for (k, v) in &self.global {
            writeln!(f, "    {}: {}", k, v)?;
        }
        writeln!(f, "  ConnTrack:")?;
        for entry in &self.conn_track {
            writeln!(f, "    {}", entry)?;
        }
        writeln!(f, "  Rules:")?;
        for rule_stat in &self.rules {
            if let Some(rule) = &rule_stat.rule {
                write!(f, "    {} ", rule)?;
            } else {
                write!(f, "    <default/none> ")?;
            }
            if let Some(stat) = &rule_stat.stat {
                writeln!(f, "{}", stat)?;
            } else {
                writeln!(f)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod port_tests {
    use super::*;

    #[test]
    fn acl_port_range_bounds() {
        for (input, first, last) in [
            ("0", 0, 0),
            ("65535", 65535, 65535),
            ("0080-0080", 80, 80),
            ("8000-9000", 8000, 9000),
        ] {
            let range: AclPortRange = input.parse().unwrap();
            assert_eq!((range.start(), range.end()), (first, last));
            assert!(range.contains(first) && range.contains(last));
            if first > 0 {
                assert!(!range.contains(first - 1));
            }
            if last < u16::MAX {
                assert!(!range.contains(last + 1));
            }
        }
        for input in ["", " 80", "80 - 90", "90-80", "65536", "1-2-3"] {
            assert!(input.parse::<AclPortRange>().is_err(), "{input}");
        }
        assert!(
            AclPortRange::parse_rule_port(" 80 - 90 ")
                .unwrap()
                .contains(85)
        );
    }
}
