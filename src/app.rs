use std::time::{Duration, Instant};

use crate::collector::{self, Socket};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ProtocolFilter {
    All,
    Tcp,
    Udp,
}

pub struct App {
    pub sockets: Vec<Socket>,
    pub error: Option<String>,
    pub filter: ProtocolFilter,
    pub selected: usize,
    refreshed_at: Instant,
}

impl App {
    pub fn new() -> Self {
        let mut app = Self {
            sockets: Vec::new(),
            error: None,
            filter: ProtocolFilter::All,
            selected: 0,
            refreshed_at: Instant::now(),
        };
        app.refresh();
        app
    }

    pub fn refresh(&mut self) {
        let snapshot = collector::collect();
        self.sockets = snapshot.sockets;
        self.error = snapshot.error;
        self.refreshed_at = Instant::now();
        self.selected = self.selected.min(self.rows().len().saturating_sub(1));
    }

    pub fn rows(&self) -> Vec<&Socket> {
        self.sockets
            .iter()
            .filter(|socket| match self.filter {
                ProtocolFilter::All => true,
                ProtocolFilter::Tcp => socket.protocol == "TCP",
                ProtocolFilter::Udp => socket.protocol == "UDP",
            })
            .collect()
    }

    pub fn selected_socket(&self) -> Option<&Socket> {
        self.rows().get(self.selected).copied()
    }

    pub fn move_selection(&mut self, offset: isize) {
        let count = self.rows().len();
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
        self.selected = self.selected.min(self.rows().len().saturating_sub(1));
    }

    pub fn refresh_due(&self) -> bool {
        self.refreshed_at.elapsed() >= Duration::from_secs(2)
    }

    pub fn filter_name(&self) -> &'static str {
        match self.filter {
            ProtocolFilter::All => "ALL",
            ProtocolFilter::Tcp => "TCP",
            ProtocolFilter::Udp => "UDP",
        }
    }
}
