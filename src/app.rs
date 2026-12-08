use std::{
    collections::{BTreeMap, HashSet},
    time::{Duration, Instant},
};

use crate::collector::{self, Socket};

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
}

pub struct ProcessGroup<'a> {
    pub key: GroupKey,
    pub sockets: Vec<&'a Socket>,
}

#[derive(Clone, Debug)]
pub enum VisibleRow {
    Group(GroupKey),
    Socket { group: GroupKey, index: usize },
}

pub struct App {
    pub sockets: Vec<Socket>,
    pub error: Option<String>,
    pub filter: ProtocolFilter,
    pub expanded: HashSet<GroupKey>,
    pub selected: usize,
    pub loading: bool,
    refreshed_at: Instant,
}

impl App {
    pub fn new() -> Self {
        let app = Self {
            sockets: Vec::new(),
            error: None,
            filter: ProtocolFilter::All,
            expanded: HashSet::new(),
            selected: 0,
            loading: true,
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

    pub fn groups(&self) -> Vec<ProcessGroup<'_>> {
        let mut grouped = BTreeMap::<GroupKey, Vec<&Socket>>::new();
        for socket in &self.sockets {
            if !self.matches_filter(socket) {
                continue;
            }
            grouped
                .entry(Self::group_key(socket))
                .or_default()
                .push(socket);
        }

        grouped
            .into_iter()
            .map(|(key, mut sockets)| {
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
                ProcessGroup { key, sockets }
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

    fn matches_filter(&self, socket: &Socket) -> bool {
        match self.filter {
            ProtocolFilter::All => true,
            ProtocolFilter::Tcp => socket.protocol == "TCP",
            ProtocolFilter::Udp => socket.protocol == "UDP",
        }
    }

    fn group_key(socket: &Socket) -> GroupKey {
        if socket.pid == 0 {
            GroupKey {
                kind: GroupKind::Unattributed,
                pid: 0,
                name: "Unattributed".to_owned(),
            }
        } else if socket.owner_count > 1 {
            GroupKey {
                kind: GroupKind::Shared,
                pid: 0,
                name: "Shared sockets".to_owned(),
            }
        } else {
            GroupKey {
                kind: GroupKind::Process,
                pid: socket.pid,
                name: socket.process.clone(),
            }
        }
    }
}
