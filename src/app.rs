use std::{
    collections::{BTreeMap, HashSet, VecDeque},
    time::{Duration, Instant},
};

use crate::collector::{self, ConnectionEvent, Socket};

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
            refreshed_at: Instant::now(),
        };
        app
    }

    pub fn refresh(&mut self) {
        let snapshot = collector::collect();
        self.sockets = snapshot.sockets;
        self.error = snapshot.error;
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
        for event in batch.events {
            self.events.push_back(event);
        }
        while self.events.len() > 2_000 {
            self.events.pop_front();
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
        if event.kind == "TCP STATE" || event.pid == 0 {
            GroupKey {
                kind: GroupKind::Unattributed,
                pid: 0,
                name: "Kernel events".to_owned(),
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
    use super::{App, GroupKind};
    use crate::collector::ConnectionEvent;

    fn process_event(process_start_ticks: u64) -> ConnectionEvent {
        ConnectionEvent {
            timestamp: "2026-12-10 00:00:00.000".to_owned(),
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
}
