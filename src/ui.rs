use ratatui::{
    Frame,
    layout::{Constraint, Layout},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Cell, Paragraph, Row, Table, TableState, Wrap},
};

use crate::app::{App, GroupKey, GroupKind, ProcessGroup, VisibleRow};

const GOLD: Color = Color::Rgb(190, 174, 38);
const TEAL: Color = Color::Rgb(75, 151, 151);
const AMBER: Color = Color::Rgb(190, 137, 43);
const GREEN: Color = Color::Rgb(117, 153, 105);
const PAPER: Color = Color::Rgb(228, 222, 190);
const MUTED: Color = Color::Rgb(148, 143, 119);
const SELECTED: Color = Color::Rgb(48, 48, 35);

pub fn draw(frame: &mut Frame, app: &App) {
    let area = frame.area();
    if area.width < 76 || area.height < 23 {
        frame.render_widget(
            Paragraph::new("Resize the terminal to at least 76 columns by 23 rows.")
                .style(Style::default().fg(PAPER).bg(Color::Black)),
            area,
        );
        return;
    }

    frame.render_widget(
        Block::default().style(Style::default().bg(Color::Black)),
        area,
    );

    let sections = Layout::vertical([
        Constraint::Length(3),
        Constraint::Length(3),
        Constraint::Min(2),
        Constraint::Length(12),
        Constraint::Length(2),
    ])
    .split(area);
    let (groups, visible_rows) = app.display_rows();

    draw_header(frame, sections[0]);
    draw_filters(frame, sections[1], app, groups.len());
    draw_table(frame, sections[2], app, &groups, &visible_rows);
    draw_details(frame, sections[3], app, &groups, &visible_rows);
    draw_help(frame, sections[4]);
}

fn draw_header(frame: &mut Frame, area: ratatui::layout::Rect) {
    let platform = match std::env::consts::OS {
        "macos" => "MACOS",
        "windows" => "WINDOWS",
        _ => "LINUX",
    };
    let header = Paragraph::new(vec![
        Line::from(vec![
            Span::styled(
                "PORTDOG",
                Style::default().fg(GOLD).add_modifier(Modifier::BOLD),
            ),
            Span::styled("  /  NETWORK SOCKETS", Style::default().fg(PAPER)),
        ]),
        Line::from(vec![
            Span::styled(platform, Style::default().fg(MUTED)),
            Span::raw("  |  "),
            Span::styled("LOCAL", Style::default().fg(GREEN)),
            Span::raw("  |  "),
            Span::styled("READ ONLY", Style::default().fg(GOLD)),
        ]),
    ])
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(GOLD)),
    );
    frame.render_widget(header, area);
}

fn draw_filters(frame: &mut Frame, area: ratatui::layout::Rect, app: &App, group_count: usize) {
    let status = if app.loading {
        format!("PROTOCOL: {} (T)  |  READING SNAPSHOT", app.filter_name())
    } else {
        format!(
            "AUTO 500MS | {} | {}G {}S {}E | {}",
            app.filter_name(),
            group_count,
            app.socket_count(),
            app.event_count(),
            capture_status(app)
        )
    };
    let line = Paragraph::new(Line::from(vec![
        Span::styled(
            "[INSPECTION]",
            Style::default().fg(GOLD).add_modifier(Modifier::BOLD),
        ),
        Span::raw("  "),
        Span::styled(status, Style::default().fg(TEAL)),
    ]))
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(GOLD)),
    );
    frame.render_widget(line, area);
}

fn capture_status(app: &App) -> &'static str {
    if let Some(error) = &app.event_capture_error {
        let error = error.to_ascii_lowercase();
        if error.contains("admin") || error.contains("elevation") {
            "EVENTS NEED ADMIN"
        } else if error.contains("perfmon")
            || error.contains("root")
            || error.contains("permission")
        {
            "EVENTS NEED ROOT"
        } else if app.event_coverage.is_some() {
            "EVENTS PARTIAL"
        } else {
            "EVENTS UNAVAILABLE"
        }
    } else if app.event_coverage.is_some() {
        "EVENTS ACTIVE"
    } else {
        "EVENTS STARTING"
    }
}

fn uid_label(uid: u32) -> String {
    if uid == u32::MAX {
        "unavailable".to_owned()
    } else {
        uid.to_string()
    }
}

fn parent_label(pid: u32, name: &str) -> String {
    if pid == 0 {
        "unavailable".to_owned()
    } else if name.is_empty() {
        format!("PID {pid}")
    } else {
        format!("PID {pid} {name}")
    }
}

fn started_label(value: &str) -> &str {
    if value.is_empty() {
        "unavailable"
    } else {
        value
    }
}

fn draw_table(
    frame: &mut Frame,
    area: ratatui::layout::Rect,
    app: &App,
    groups: &[ProcessGroup<'_>],
    visible_rows: &[VisibleRow],
) {
    if app.loading {
        let loading = Paragraph::new("Reading current socket tables and process owners.")
            .style(Style::default().fg(PAPER))
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(GOLD)),
            );
        frame.render_widget(loading, area);
        return;
    }

    if let Some(error) = &app.error {
        let message = Paragraph::new(vec![
            Line::from(Span::styled(
                "COLLECTION ERROR",
                Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
            )),
            Line::from(error.as_str()),
        ])
        .style(Style::default().fg(PAPER))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(GOLD)),
        );
        frame.render_widget(message, area);
        return;
    }

    let rows = visible_rows.iter().map(|visible| match visible {
        VisibleRow::Group(key) => {
            let group = find_group(groups, key);
            let marker = if app.expanded.contains(key) {
                "[-]"
            } else {
                "[+]"
            };
            let identity = match key.kind {
                GroupKind::Process => format!("PID {}", key.pid),
                GroupKind::Shared => "shared".to_owned(),
                GroupKind::Unattributed => "unknown".to_owned(),
            };
            Row::new([
                Cell::from(format!("{} {}", marker, key.name)),
                Cell::from(identity),
                Cell::from(format!("{}S {}E", group.sockets.len(), group.events.len())),
                Cell::from(""),
                Cell::from(""),
            ])
            .style(Style::default().fg(GOLD).add_modifier(Modifier::BOLD))
        }
        VisibleRow::Socket { group: key, index } => {
            let group = find_group(groups, key);
            let socket = group.sockets[*index];
            let identity = match key.kind {
                GroupKind::Process => format!("PID {}", key.pid),
                GroupKind::Shared => format!("{} owners", socket.owner_count),
                GroupKind::Unattributed => "unknown".to_owned(),
            };
            let protocol_color = if socket.protocol == "TCP" {
                TEAL
            } else {
                AMBER
            };
            Row::new([
                Cell::from(format!("  {} {}", socket.protocol, socket.family))
                    .style(Style::default().fg(protocol_color)),
                Cell::from(identity).style(Style::default().fg(MUTED)),
                Cell::from(socket.local.as_str()).style(Style::default().fg(TEAL)),
                Cell::from(socket.domain.as_deref().unwrap_or(&socket.remote))
                    .style(Style::default().fg(AMBER)),
                Cell::from(socket.state.as_str()).style(Style::default().fg(GREEN)),
            ])
        }
        VisibleRow::Event { group: key, index } => {
            let group = find_group(groups, key);
            let event = group.events[*index];
            let identity = if event.pid == 0 {
                "kernel".to_owned()
            } else {
                format!("PID {}", event.pid)
            };
            let color = match event.protocol.as_str() {
                "TCP" => TEAL,
                "UDP" => AMBER,
                _ => MUTED,
            };
            let alert_marker = if event.alert.is_some() { "NEW " } else { "" };
            let event_color = if event.alert.is_some() { AMBER } else { color };
            Row::new([
                Cell::from(format!(
                    "  {}{} {}",
                    alert_marker, event.protocol, event.kind
                ))
                .style(Style::default().fg(event_color)),
                Cell::from(identity).style(Style::default().fg(MUTED)),
                Cell::from(event.local.as_str()).style(Style::default().fg(TEAL)),
                Cell::from(event.domain.as_deref().unwrap_or(&event.remote))
                    .style(Style::default().fg(AMBER)),
                Cell::from(event.timestamp.as_str()).style(Style::default().fg(GREEN)),
            ])
        }
    });

    let header = Row::new([
        "PROCESS / EVENT",
        "IDENTITY",
        "LOCAL / COUNT",
        "REMOTE/NAME",
        "STATE / TIME",
    ])
    .style(Style::default().fg(GOLD).add_modifier(Modifier::BOLD));
    let table = Table::new(
        rows,
        [
            Constraint::Length(16),
            Constraint::Length(12),
            Constraint::Percentage(21),
            Constraint::Percentage(21),
            Constraint::Length(10),
        ],
    )
    .header(header)
    .row_highlight_style(
        Style::default()
            .bg(SELECTED)
            .fg(PAPER)
            .add_modifier(Modifier::BOLD),
    )
    .highlight_symbol("> ")
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(GOLD))
            .title(" Processes and sockets "),
    );

    let mut state = TableState::default().with_selected(if visible_rows.is_empty() {
        None
    } else {
        Some(app.selected)
    });
    frame.render_stateful_widget(table, area, &mut state);
}

fn draw_details(
    frame: &mut Frame,
    area: ratatui::layout::Rect,
    app: &App,
    groups: &[ProcessGroup<'_>],
    visible_rows: &[VisibleRow],
) {
    if app.loading {
        let loading = Paragraph::new("Refreshing current socket details.")
            .style(Style::default().fg(PAPER))
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(GOLD))
                    .title(" Details "),
            );
        frame.render_widget(loading, area);
        return;
    }

    let lines = match visible_rows.get(app.selected) {
        Some(VisibleRow::Group(key)) => {
            let group = find_group(groups, key);
            match key.kind {
                GroupKind::Process => {
                    if app.expanded.contains(key) {
                        let socket = group.sockets.first();
                        let event = group.events.first();
                        let uid = socket
                            .map(|socket| socket.uid)
                            .filter(|uid| *uid != u32::MAX)
                            .or_else(|| event.map(|event| event.uid))
                            .unwrap_or(u32::MAX);
                        let parent_pid = socket
                            .map(|socket| socket.parent_pid)
                            .filter(|pid| *pid != 0)
                            .or_else(|| event.map(|event| event.parent_pid))
                            .unwrap_or(0);
                        let parent_process = socket
                            .map(|socket| socket.parent_process.as_str())
                            .filter(|name| !name.is_empty())
                            .or_else(|| {
                                event
                                    .map(|event| event.parent_process.as_str())
                                    .filter(|name| !name.is_empty())
                            })
                            .unwrap_or("");
                        let started_at = socket
                            .map(|socket| socket.started_at.as_str())
                            .filter(|value| !value.is_empty())
                            .or_else(|| {
                                event
                                    .map(|event| event.started_at.as_str())
                                    .filter(|value| !value.is_empty())
                            })
                            .unwrap_or("unavailable");
                        let executable = socket
                            .map(|socket| socket.executable.as_str())
                            .filter(|path| !path.is_empty())
                            .or_else(|| {
                                event
                                    .map(|event| event.executable.as_str())
                                    .filter(|path| !path.is_empty())
                            })
                            .unwrap_or("unavailable");
                        let mut lines = vec![
                            Line::from(Span::styled(
                                "ADVANCED DETAILS",
                                Style::default().fg(GOLD).add_modifier(Modifier::BOLD),
                            )),
                            Line::from(format!(
                                "{} | PID {} | UID {}",
                                key.name,
                                key.pid,
                                uid_label(uid)
                            )),
                            Line::from(format!(
                                "Parent: {}",
                                parent_label(parent_pid, parent_process)
                            )),
                            Line::from(format!("Started: {}", started_label(started_at))),
                            Line::from(format!("Executable: {}", executable)),
                            Line::from(format!(
                                "{} current sockets | {} recent events",
                                group.sockets.len(),
                                group.events.len()
                            )),
                            Line::from(format!("Event capture: {}", capture_status(app))),
                            Line::from(format!("Collector dropped: {}", app.dropped_events)),
                        ];
                        if let Some(error) = &app.event_capture_error {
                            lines.push(Line::from(format!("Capture: {error}")));
                        }
                        if let Some(coverage) = &app.event_coverage {
                            lines.push(Line::from(format!("Coverage: {coverage}")));
                        }
                        if app.alerts_limited || app.dns_mappings_limited {
                            let mut limits = Vec::new();
                            if app.alerts_limited {
                                limits.push("first-seen tracking");
                            }
                            if app.dns_mappings_limited {
                                limits.push("DNS evidence");
                            }
                            lines.push(Line::from(format!(
                                "Tracking limit reached: {}",
                                limits.join(", ")
                            )));
                        }
                        lines.push(Line::from("Press Enter to collapse this process."));
                        lines
                    } else {
                        vec![
                            Line::from(Span::styled(
                                "PROCESS",
                                Style::default().fg(GOLD).add_modifier(Modifier::BOLD),
                            )),
                            Line::from(format!("{} | PID {}", key.name, key.pid)),
                            Line::from(format!(
                                "{} current sockets | {} recent events",
                                group.sockets.len(),
                                group.events.len()
                            )),
                            Line::from("Press Enter to expand for Advanced Details."),
                        ]
                    }
                }
                GroupKind::Shared => vec![
                    Line::from(Span::styled(
                        "SHARED SOCKETS",
                        Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
                    )),
                    Line::from(format!(
                        "{} sockets have multiple current owners.",
                        group.sockets.len()
                    )),
                    Line::from(
                        "Shared sockets stay separate instead of being assigned to one process.",
                    ),
                ],
                GroupKind::Unattributed => {
                    if key.name == "Kernel events" {
                        vec![
                            Line::from(Span::styled(
                                "KERNEL SOCKET EVENTS",
                                Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
                            )),
                            Line::from(format!(
                                "{} TCP state changes observed.",
                                group.events.len()
                            )),
                            Line::from(
                                "The kernel tracepoint does not reliably identify the owning process.",
                            ),
                        ]
                    } else if key.name == "Unattributed events" {
                        vec![
                            Line::from(Span::styled(
                                "UNATTRIBUTED EVENTS",
                                Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
                            )),
                            Line::from(format!(
                                "{} network events have no reliable process owner.",
                                group.events.len()
                            )),
                        ]
                    } else {
                        vec![
                            Line::from(Span::styled(
                                "UNATTRIBUTED SOCKETS",
                                Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
                            )),
                            Line::from(format!(
                                "{} sockets have no readable process owner.",
                                group.sockets.len()
                            )),
                            Line::from(
                                "The process may have exited or be outside this user's access.",
                            ),
                        ]
                    }
                }
            }
        }
        Some(VisibleRow::Socket { group: key, index }) => {
            let group = find_group(groups, key);
            let socket = group.sockets[*index];
            let owner = match key.kind {
                GroupKind::Process => format!("PID {} {}", key.pid, key.name),
                GroupKind::Shared => format!("shared by {} processes", socket.owner_count),
                GroupKind::Unattributed => "unattributed".to_owned(),
            };
            let mut lines = vec![
                Line::from(format!(
                    "{} {} {} | Owner: {}",
                    socket.protocol, socket.family, socket.state, owner
                )),
                Line::from(format!("Local: {}", socket.local)),
                Line::from(format!(
                    "Remote: {}",
                    socket.domain.as_ref().map_or_else(
                        || socket.remote.clone(),
                        |domain| format!("{domain} ({})", socket.remote)
                    )
                )),
            ];
            if key.kind == GroupKind::Process {
                lines.push(Line::from(format!("User ID: {}", uid_label(socket.uid))));
                lines.push(Line::from(format!(
                    "Parent: {}",
                    parent_label(socket.parent_pid, &socket.parent_process)
                )));
                lines.push(Line::from(format!(
                    "Started: {}",
                    started_label(&socket.started_at)
                )));
                lines.push(Line::from(format!(
                    "Executable: {}",
                    if socket.executable.is_empty() {
                        "unavailable"
                    } else {
                        socket.executable.as_str()
                    }
                )));
            }
            if let Some(evidence) = &socket.domain_evidence {
                lines.push(Line::from(format!("Domain evidence: {evidence}")));
            }
            lines
        }
        Some(VisibleRow::Event { group: key, index }) => {
            let group = find_group(groups, key);
            let event = group.events[*index];
            let context = if key.kind == GroupKind::Unattributed {
                format!("Kernel PID {} {}", event.pid, event.process)
            } else {
                format!("PID {} {}", event.pid, event.process)
            };
            let remote = match (event.domain.as_deref(), event.resolved_ip.as_deref()) {
                (Some(domain), Some(ip)) => {
                    format!("DNS response: {domain} -> {ip} | server {}", event.remote)
                }
                (Some(domain), None) => format!("{domain} ({})", event.remote),
                (None, Some(ip)) => format!("{} | DNS address: {ip}", event.remote),
                (None, None) => event.remote.clone(),
            };
            let mut lines = vec![
                Line::from(Span::styled(
                    "NETWORK EVENT",
                    Style::default().fg(GOLD).add_modifier(Modifier::BOLD),
                )),
                Line::from(format!(
                    "{} | {} {} | {}",
                    event.timestamp, event.protocol, event.family, event.kind
                )),
                Line::from(format!("{} | UID {}", context, uid_label(event.uid))),
                Line::from(format!(
                    "Direction: {} | State: {}",
                    event.direction, event.state
                )),
                Line::from(format!("Local: {}", event.local)),
                Line::from(format!("Remote: {remote}")),
            ];
            if let Some(evidence) = &event.domain_evidence {
                lines.push(Line::from(format!("Evidence: {evidence}")));
            }
            if let Some(alert) = &event.alert {
                lines.push(Line::from(format!("First-seen alert: {alert}")));
                lines.push(Line::from(
                    "First seen in this session; not a maliciousness verdict.",
                ));
            }
            lines.push(Line::from(format!(
                "Source: {}{}",
                event.source,
                if event.fd >= 0 {
                    format!(" | FD {}", event.fd)
                } else {
                    String::new()
                }
            )));
            lines
        }
        None => vec![
            Line::from(Span::styled(
                "SNAPSHOT",
                Style::default().fg(GOLD).add_modifier(Modifier::BOLD),
            )),
            Line::from("No sockets are visible in this snapshot."),
            Line::from(format!("Event capture: {}", capture_status(app))),
        ],
    };
    let detail = Paragraph::new(lines)
        .wrap(Wrap { trim: true })
        .style(Style::default().fg(PAPER))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(GOLD))
                .title(" Details "),
        );
    frame.render_widget(detail, area);
}

fn find_group<'g, 's>(groups: &'g [ProcessGroup<'s>], key: &GroupKey) -> &'g ProcessGroup<'s> {
    groups
        .iter()
        .find(|group| &group.key == key)
        .expect("visible rows refer to current process groups")
}

fn draw_help(frame: &mut Frame, area: ratatui::layout::Rect) {
    let help = Paragraph::new(vec![
        Line::from("UP/DOWN OR J/K SELECT  |  ENTER EXPAND/COLLAPSE"),
        Line::from("T FILTER  |  R REFRESH  |  Q QUIT  |  Refresh target: 500 ms"),
    ])
    .style(Style::default().fg(MUTED));
    frame.render_widget(help, area);
}
