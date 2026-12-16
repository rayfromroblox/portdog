use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use crate::collector::{self, ConnectionEvent, Socket};

const MAX_SESSION_DESTINATIONS: usize = 10_000;
const MAX_DNS_MAPPINGS: usize = 4_096;
const MAX_DOMAINS_PER_IP: usize = 8;
const MAX_DNS_EVIDENCE_TTL_SECONDS: u32 = 86_400;

type DnsKey = (u32, u64, String);

#[derive(Clone)]
struct DnsMapping {
    domain: String,
    observed_at: String,
    expires_at_ms: u64,
    ttl_seconds: u32,
}

#[derive(Clone, Default)]
struct DnsRecord {
    mappings: Vec<DnsMapping>,
    overflow_until_ms: u64,
}

enum DomainLookup {
    None,
    Matched(DnsMapping),
    Ambiguous,
}

fn normalize_ip(value: &str) -> Option<String> {
    let ip = value.parse::<IpAddr>().ok()?;
    let normalized = match ip {
        IpAddr::V4(ipv4) => IpAddr::V4(ipv4),
        IpAddr::V6(ipv6) => ipv6.to_ipv4_mapped().map_or(IpAddr::V6(ipv6), IpAddr::V4),
    };
    Some(normalized.to_string())
}

fn current_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum ProtocolFilter {
    All,
    Tcp,
    Udp,
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum GroupKind {
    Process,
    Shared,
    Unattributed,
}

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct GroupKey {
    pub kind: GroupKind,
    pub pid: u32,
    pub name: String,
    pub process_start_ticks: u64,
}

pub struct ProcessGroup<'a> {
    pub key: GroupKey,
    pub sockets: Vec<&'a Socket>,
    pub events: Vec<&'a ConnectionEvent>,
}

#[derive(Clone, Debug)]
pub enum VisibleRow {
    Group(GroupKey),
    Socket { group: GroupKey, index: usize },
    Event { group: GroupKey, index: usize },
}

pub struct App {
    pub sockets: Vec<Socket>,
    pub error: Option<String>,
    pub filter: ProtocolFilter,
    pub expanded: HashSet<GroupKey>,
    pub selected: usize,
    pub loading: bool,
    pub events: VecDeque<ConnectionEvent>,
    pub event_capture_error: Option<String>,
    pub event_coverage: Option<String>,
    pub dropped_events: u64,
    pub alerts_limited: bool,
    pub dns_mappings_limited: bool,
    seen_destinations: HashSet<(u32, u64, String, String, String, String)>,
    dns_mappings: HashMap<DnsKey, DnsRecord>,
    refreshed_at: Instant,
}

impl App {
    pub fn new() -> Self {
        let event_capture_error = collector::start_event_capture();
        let app = Self {
            sockets: Vec::new(),
            error: None,
            filter: ProtocolFilter::All,
            expanded: HashSet::new(),
            selected: 0,
            loading: true,
            events: VecDeque::new(),
            event_capture_error,
            event_coverage: None,
            dropped_events: 0,
            alerts_limited: false,
            dns_mappings_limited: false,
            seen_destinations: HashSet::new(),
            dns_mappings: HashMap::new(),
            refreshed_at: Instant::now(),
        };
        app
    }

    pub fn refresh(&mut self) {
        let snapshot = collector::collect();
        self.sockets = snapshot.sockets;
        self.error = snapshot.error;
        self.apply_dns_evidence_to_sockets(current_epoch_ms());
        self.loading = false;
        self.refreshed_at = Instant::now();

        let active_keys = self
            .groups()
            .into_iter()
            .map(|group| group.key)
            .collect::<HashSet<_>>();
        self.expanded.retain(|key| active_keys.contains(key));
        self.selected = self
            .selected
            .min(self.visible_rows().len().saturating_sub(1));
    }

    pub fn request_refresh(&mut self) {
        self.loading = true;
    }

    pub fn poll_event_capture(&mut self) {
        let batch = collector::poll_events();
        if let Some(error) = batch.error {
            self.event_capture_error = Some(error);
        }
        if let Some(coverage) = batch.coverage {
            self.event_coverage = Some(coverage);
        }
        self.dropped_events = batch.dropped;
        self.prune_dns_mappings(current_epoch_ms());
        for event in batch.events {
            self.observe_event(event);
        }
        while self.events.len() > 2_000 {
            self.events.pop_front();
        }
    }

    fn observe_event(&mut self, mut event: ConnectionEvent) {
        match event.kind.as_str() {
            "DNS QUERY" => {
                if let Some(domain) = &event.domain {
                    event.domain_evidence = Some(format!(
                        "DNS query for {domain} observed; no response recorded yet."
                    ));
                }
            }
            "DNS RESPONSE" => self.record_dns_response(&mut event),
            _ => self.apply_domain_evidence(&mut event),
        }

        self.mark_first_seen_destination(&mut event);
        self.events.push_back(event);
    }

    fn record_dns_response(&mut self, event: &mut ConnectionEvent) {
        let Some(domain) = event.domain.as_deref().map(str::to_ascii_lowercase) else {
            return;
        };
        let Some(resolved_ip) = event.resolved_ip.as_deref().and_then(normalize_ip) else {
            return;
        };

        event.domain = Some(domain.clone());
        event.resolved_ip = Some(resolved_ip.clone());
        event.domain_evidence = Some(if event.dns_ttl == 0 {
            "DNS response observed; no usable TTL.".to_owned()
        } else {
            format!("DNS response observed (TTL {}s).", event.dns_ttl)
        });

        if event.pid == 0
            || event.process_start_ticks == 0
            || event.timestamp_ms == 0
            || event.dns_ttl == 0
        {
            return;
        }

        self.prune_dns_mappings(event.timestamp_ms);
        let key = (event.pid, event.process_start_ticks, resolved_ip);
        if !self.dns_mappings.contains_key(&key) && self.dns_mappings.len() >= MAX_DNS_MAPPINGS {
            self.dns_mappings_limited = true;
            return;
        }

        let effective_ttl = event.dns_ttl.min(MAX_DNS_EVIDENCE_TTL_SECONDS);
        let mapping = DnsMapping {
            domain,
            observed_at: event.timestamp.clone(),
            expires_at_ms: event
                .timestamp_ms
                .saturating_add(u64::from(effective_ttl) * 1000),
            ttl_seconds: event.dns_ttl,
        };
        let mut limit_reached = false;
        {
            let record = self.dns_mappings.entry(key).or_default();
            if let Some(existing) = record
                .mappings
                .iter_mut()
                .find(|existing| existing.domain == mapping.domain)
            {
                if mapping.expires_at_ms > existing.expires_at_ms {
                    *existing = mapping;
                }
            } else if record.mappings.len() < MAX_DOMAINS_PER_IP {
                record.mappings.push(mapping);
            } else {
                record.overflow_until_ms = record.overflow_until_ms.max(mapping.expires_at_ms);
                limit_reached = true;
            }
        }
        self.dns_mappings_limited |= limit_reached;
    }

    fn lookup_domain(
        mappings: &HashMap<DnsKey, DnsRecord>,
        pid: u32,
        process_start_ticks: u64,
        ip: &str,
        at_ms: u64,
    ) -> DomainLookup {
        let key = (pid, process_start_ticks, ip.to_owned());
        let Some(record) = mappings.get(&key) else {
            return DomainLookup::None;
        };
        if record.overflow_until_ms > at_ms {
            return DomainLookup::Ambiguous;
        }

        let mut matching: Option<DnsMapping> = None;
        for candidate in record
            .mappings
            .iter()
            .filter(|candidate| candidate.expires_at_ms > at_ms)
        {
            if let Some(existing) = &matching {
                if existing.domain != candidate.domain {
                    return DomainLookup::Ambiguous;
                }
            } else {
                matching = Some(candidate.clone());
            }
        }
        matching.map_or(DomainLookup::None, DomainLookup::Matched)
    }

    fn apply_domain_evidence(&self, event: &mut ConnectionEvent) {
        if event.pid == 0 || event.process_start_ticks == 0 || event.timestamp_ms == 0 {
            return;
        }
        let Some(ip) = event.remote_ip.as_deref().and_then(normalize_ip) else {
            return;
        };
        match Self::lookup_domain(
            &self.dns_mappings,
            event.pid,
            event.process_start_ticks,
            &ip,
            event.timestamp_ms,
        ) {
            DomainLookup::None => {}
            DomainLookup::Matched(mapping) => {
                event.domain = Some(mapping.domain.clone());
                event.domain_evidence = Some(format!(
                    "Same-process DNS response at {} (TTL {}s).",
                    mapping.observed_at, mapping.ttl_seconds
                ));
            }
            DomainLookup::Ambiguous => {
                event.domain = None;
                event.domain_evidence = Some(format!(
                    "Ambiguous: multiple same-process DNS names match {ip}; left unassigned."
                ));
            }
        }
    }

    fn mark_first_seen_destination(&mut self, event: &mut ConnectionEvent) {
        if !matches!(event.kind.as_str(), "CONNECT ATTEMPT" | "SENDTO")
            || event.direction != "egress"
            || event.pid == 0
            || matches!(event.remote.as_str(), "" | "unknown" | "*")
        {
            return;
        }
        let key = (
            event.pid,
            event.process_start_ticks,
            event.process.clone(),
            event.protocol.clone(),
            event.family.clone(),
            event.remote.clone(),
        );
        if self.seen_destinations.contains(&key) {
            return;
        }
        if self.seen_destinations.len() >= MAX_SESSION_DESTINATIONS {
            self.alerts_limited = true;
            return;
        }

        self.seen_destinations.insert(key);
        event.alert = Some(format!(
            "First outbound destination seen by PID {} this session.",
            event.pid
        ));
    }

    fn prune_dns_mappings(&mut self, now_ms: u64) {
        self.dns_mappings.retain(|_, mappings| {
            mappings
                .mappings
                .retain(|mapping| mapping.expires_at_ms > now_ms);
            if mappings.overflow_until_ms <= now_ms {
                mappings.overflow_until_ms = 0;
            }
            !mappings.mappings.is_empty() || mappings.overflow_until_ms > now_ms
        });
    }

    fn apply_dns_evidence_to_sockets(&mut self, now_ms: u64) {
        self.prune_dns_mappings(now_ms);
        for socket in &mut self.sockets {
            socket.domain = None;
            socket.domain_evidence = None;
            if socket.pid == 0 || socket.process_start_ticks == 0 {
                continue;
            }
            let Ok(address) = socket.remote.parse::<SocketAddr>() else {
                continue;
            };
            if address.ip().is_unspecified() {
                continue;
            }
            let Some(ip) = normalize_ip(&address.ip().to_string()) else {
                continue;
            };
            match Self::lookup_domain(
                &self.dns_mappings,
                socket.pid,
                socket.process_start_ticks,
                &ip,
                now_ms,
            ) {
                DomainLookup::None => {}
                DomainLookup::Matched(mapping) => {
                    socket.domain = Some(mapping.domain.clone());
                    socket.domain_evidence = Some(format!(
                        "Same-process DNS response at {} (TTL {}s).",
                        mapping.observed_at, mapping.ttl_seconds
                    ));
                }
                DomainLookup::Ambiguous => {
                    socket.domain_evidence = Some(format!(
                        "Ambiguous: multiple same-process DNS names match {ip}; left unassigned."
                    ));
                }
            }
        }
    }

    pub fn groups(&self) -> Vec<ProcessGroup<'_>> {
        let mut grouped = BTreeMap::<GroupKey, (Vec<&Socket>, Vec<&ConnectionEvent>)>::new();
        for socket in &self.sockets {
            if !self.matches_filter(socket) {
                continue;
            }
            grouped
                .entry(Self::group_key(socket))
                .or_default()
                .0
                .push(socket);
        }

        for event in &self.events {
            if !self.matches_event(event) {
                continue;
            }
            grouped
                .entry(Self::event_group_key(event))
                .or_default()
                .1
                .push(event);
        }

        grouped
            .into_iter()
            .map(|(key, (mut sockets, mut events))| {
                sockets.sort_by(|left, right| {
                    (
                        &left.protocol,
                        &left.family,
                        &left.local,
                        &left.remote,
                        &left.state,
                    )
                        .cmp(&(
                            &right.protocol,
                            &right.family,
                            &right.local,
                            &right.remote,
                            &right.state,
                        ))
                });
                events.sort_by(|left, right| left.timestamp.cmp(&right.timestamp));
                ProcessGroup {
                    key,
                    sockets,
                    events,
                }
            })
            .collect()
    }

    pub fn display_rows(&self) -> (Vec<ProcessGroup<'_>>, Vec<VisibleRow>) {
        let groups = self.groups();
        let mut rows = Vec::new();
        for group in &groups {
            let key = group.key.clone();
            rows.push(VisibleRow::Group(key.clone()));
            if self.expanded.contains(&key) {
                rows.extend((0..group.sockets.len()).map(|index| VisibleRow::Socket {
                    group: key.clone(),
                    index,
                }));
                rows.extend((0..group.events.len()).map(|index| VisibleRow::Event {
                    group: key.clone(),
                    index,
                }));
            }
        }
        (groups, rows)
    }

    pub fn visible_rows(&self) -> Vec<VisibleRow> {
        self.display_rows().1
    }

    pub fn toggle_expansion(&mut self) {
        let row = self.visible_rows().get(self.selected).cloned();
        if let Some(VisibleRow::Group(key)) = row {
            if !self.expanded.remove(&key) {
                self.expanded.insert(key);
            }
        }
        self.selected = self
            .selected
            .min(self.visible_rows().len().saturating_sub(1));
    }

    pub fn move_selection(&mut self, offset: isize) {
        let count = self.visible_rows().len();
        if count == 0 {
            self.selected = 0;
            return;
        }
        self.selected = (self.selected as isize + offset).clamp(0, count as isize - 1) as usize;
    }

    pub fn cycle_filter(&mut self) {
        self.filter = match self.filter {
            ProtocolFilter::All => ProtocolFilter::Tcp,
            ProtocolFilter::Tcp => ProtocolFilter::Udp,
            ProtocolFilter::Udp => ProtocolFilter::All,
        };
        self.selected = 0;
    }

    pub fn refresh_due(&self) -> bool {
        !self.loading && self.refreshed_at.elapsed() >= Duration::from_millis(500)
    }

    pub fn filter_name(&self) -> &'static str {
        match self.filter {
            ProtocolFilter::All => "ALL",
            ProtocolFilter::Tcp => "TCP",
            ProtocolFilter::Udp => "UDP",
        }
    }

    pub fn socket_count(&self) -> usize {
        self.sockets
            .iter()
            .filter(|socket| self.matches_filter(socket))
            .count()
    }

    pub fn event_count(&self) -> usize {
        self.events
            .iter()
            .filter(|event| self.matches_event(event))
            .count()
    }

    fn matches_filter(&self, socket: &Socket) -> bool {
        match self.filter {
            ProtocolFilter::All => true,
            ProtocolFilter::Tcp => socket.protocol == "TCP",
            ProtocolFilter::Udp => socket.protocol == "UDP",
        }
    }

    fn matches_event(&self, event: &ConnectionEvent) -> bool {
        match self.filter {
            ProtocolFilter::All => true,
            ProtocolFilter::Tcp => event.protocol == "TCP",
            ProtocolFilter::Udp => event.protocol == "UDP",
        }
    }

    fn group_key(socket: &Socket) -> GroupKey {
        if socket.pid == 0 {
            GroupKey {
                kind: GroupKind::Unattributed,
                pid: 0,
                name: "Unattributed".to_owned(),
                process_start_ticks: 0,
            }
        } else if socket.owner_count > 1 {
            GroupKey {
                kind: GroupKind::Shared,
                pid: 0,
                name: "Shared sockets".to_owned(),
                process_start_ticks: 0,
            }
        } else {
            GroupKey {
                kind: GroupKind::Process,
                pid: socket.pid,
                name: socket.process.clone(),
                process_start_ticks: socket.process_start_ticks,
            }
        }
    }

    fn event_group_key(event: &ConnectionEvent) -> GroupKey {
        if event.pid == 0 {
            GroupKey {
                kind: GroupKind::Unattributed,
                pid: 0,
                name: if event.kind == "TCP STATE" {
                    "Kernel events"
                } else {
                    "Unattributed events"
                }
                .to_owned(),
                process_start_ticks: 0,
            }
        } else {
            GroupKey {
                kind: GroupKind::Process,
                pid: event.pid,
                name: event.process.clone(),
                process_start_ticks: event.process_start_ticks,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::{HashMap, HashSet, VecDeque},
        time::Instant,
    };

    use super::{App, GroupKind, ProtocolFilter};
    use crate::collector::{ConnectionEvent, Socket};

    fn app() -> App {
        App {
            sockets: Vec::new(),
            error: None,
            filter: ProtocolFilter::All,
            expanded: HashSet::new(),
            selected: 0,
            loading: false,
            events: VecDeque::new(),
            event_capture_error: None,
            event_coverage: None,
            dropped_events: 0,
            alerts_limited: false,
            dns_mappings_limited: false,
            seen_destinations: HashSet::new(),
            dns_mappings: HashMap::new(),
            refreshed_at: Instant::now(),
        }
    }

    fn process_event(process_start_ticks: u64) -> ConnectionEvent {
        ConnectionEvent {
            timestamp: "2026-12-10 00:00:00.000".to_owned(),
            timestamp_ms: 2_000,
            kind: "CONNECT ATTEMPT".to_owned(),
            source: "sys_enter_connect".to_owned(),
            direction: "egress".to_owned(),
            protocol: "TCP".to_owned(),
            family: "IPv4".to_owned(),
            local: "unknown".to_owned(),
            remote: "127.0.0.1:443".to_owned(),
            state: "attempt".to_owned(),
            pid: 1234,
            process: "sample".to_owned(),
            executable: "/usr/bin/sample".to_owned(),
            uid: 1000,
            parent_pid: 1,
            parent_process: "init".to_owned(),
            started_at: "2026-12-10 00:00:00 UTC".to_owned(),
            process_start_ticks,
            fd: 4,
            remote_ip: Some("127.0.0.1".to_owned()),
            domain: None,
            resolved_ip: None,
            dns_ttl: 0,
            domain_evidence: None,
            alert: None,
        }
    }

    fn dns_answer(
        process_start_ticks: u64,
        domain: &str,
        ip: &str,
        timestamp_ms: u64,
        ttl: u32,
    ) -> ConnectionEvent {
        let mut event = process_event(process_start_ticks);
        event.timestamp = format!("at {timestamp_ms}");
        event.timestamp_ms = timestamp_ms;
        event.kind = "DNS RESPONSE".to_owned();
        event.source = "sys_exit_recvfrom (DNS)".to_owned();
        event.direction = "ingress".to_owned();
        event.protocol = "UDP".to_owned();
        event.remote = "8.8.8.8:53".to_owned();
        event.remote_ip = Some("8.8.8.8".to_owned());
        event.domain = Some(domain.to_owned());
        event.resolved_ip = Some(ip.to_owned());
        event.dns_ttl = ttl;
        event
    }

    fn outbound_event(process_start_ticks: u64, timestamp_ms: u64) -> ConnectionEvent {
        let mut event = process_event(process_start_ticks);
        event.timestamp = format!("at {timestamp_ms}");
        event.timestamp_ms = timestamp_ms;
        event.remote = "203.0.113.5:443".to_owned();
        event.remote_ip = Some("203.0.113.5".to_owned());
        event
    }

    fn socket(process_start_ticks: u64) -> Socket {
        Socket {
            protocol: "TCP".to_owned(),
            family: "IPv4".to_owned(),
            local: "127.0.0.1:50000".to_owned(),
            remote: "203.0.113.5:443".to_owned(),
            state: "ESTABLISHED".to_owned(),
            pid: 1234,
            process: "sample".to_owned(),
            executable: "/usr/bin/sample".to_owned(),
            uid: 1000,
            parent_pid: 1,
            parent_process: "init".to_owned(),
            started_at: "2026-12-10 00:00:00 UTC".to_owned(),
            process_start_ticks,
            owner_count: 1,
            domain: None,
            domain_evidence: None,
        }
    }

    #[test]
    fn reused_pid_gets_a_separate_process_group() {
        let first = process_event(100);
        let second = process_event(200);

        let first_key = App::event_group_key(&first);
        let second_key = App::event_group_key(&second);

        assert_ne!(first_key, second_key);
        assert_eq!(first_key.kind, GroupKind::Process);
        assert_eq!(first_key.pid, second_key.pid);
    }

    #[test]
    fn tcp_states_keep_a_known_owner_and_unknown_events_stay_unattributed() {
        let mut event = process_event(100);
        event.kind = "TCP STATE".to_owned();
        assert_eq!(App::event_group_key(&event).kind, GroupKind::Process);
        event.pid = 0;
        assert_eq!(App::event_group_key(&event).name, "Kernel events");
        event.kind = "DNS RESPONSE".to_owned();
        assert_eq!(App::event_group_key(&event).name, "Unattributed events");
    }

    #[test]
    fn same_process_dns_response_explains_a_later_destination() {
        let mut app = app();
        app.observe_event(dns_answer(100, "Example.TEST", "203.0.113.5", 1_000, 60));
        app.observe_event(outbound_event(100, 1_500));

        let connection = app.events.back().unwrap();
        assert_eq!(connection.domain.as_deref(), Some("example.test"));
        assert!(
            connection
                .domain_evidence
                .as_deref()
                .unwrap()
                .contains("Same-process DNS response")
        );
        assert!(
            connection
                .alert
                .as_deref()
                .unwrap()
                .contains("First outbound destination")
        );
        assert!(!connection.alert.as_deref().unwrap().contains("suspicious"));

        app.observe_event(outbound_event(100, 1_600));
        assert_eq!(app.events.back().unwrap().alert, None);
    }

    #[test]
    fn dns_without_usable_ttl_does_not_name_a_connection() {
        let mut app = app();
        app.observe_event(dns_answer(100, "example.test", "203.0.113.5", 1_000, 0));
        assert!(
            app.events
                .back()
                .unwrap()
                .domain_evidence
                .as_deref()
                .unwrap()
                .contains("no usable TTL")
        );
        app.observe_event(outbound_event(100, 1_500));
        assert_eq!(app.events.back().unwrap().domain, None);
    }

    #[test]
    fn ambiguous_dns_answers_do_not_assign_a_domain() {
        let mut app = app();
        app.observe_event(dns_answer(100, "one.example", "203.0.113.5", 1_000, 60));
        app.observe_event(dns_answer(100, "two.example", "203.0.113.5", 1_200, 60));
        app.observe_event(outbound_event(100, 1_500));

        let connection = app.events.back().unwrap();
        assert_eq!(connection.domain, None);
        assert!(
            connection
                .domain_evidence
                .as_deref()
                .unwrap()
                .contains("Ambiguous")
        );
    }

    #[test]
    fn expired_dns_answer_is_not_used_for_a_connection() {
        let mut app = app();
        app.observe_event(dns_answer(100, "example.test", "203.0.113.5", 1_000, 1));
        app.observe_event(outbound_event(100, 2_001));

        assert_eq!(app.events.back().unwrap().domain, None);
    }

    #[test]
    fn current_socket_domain_match_uses_process_start_identity() {
        let mut app = app();
        app.observe_event(dns_answer(100, "example.test", "203.0.113.5", 1_000, 60));
        app.sockets = vec![socket(100), socket(200)];
        app.apply_dns_evidence_to_sockets(1_500);

        assert_eq!(app.sockets[0].domain.as_deref(), Some("example.test"));
        assert_eq!(app.sockets[1].domain, None);
    }
}
