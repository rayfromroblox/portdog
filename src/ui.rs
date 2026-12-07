use ratatui::{
    Frame,
    layout::{Constraint, Layout},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Cell, Paragraph, Row, Table, TableState, Wrap},
};

use crate::app::App;

const GOLD: Color = Color::Rgb(190, 174, 38);
const TEAL: Color = Color::Rgb(75, 151, 151);
const AMBER: Color = Color::Rgb(190, 137, 43);
const GREEN: Color = Color::Rgb(117, 153, 105);
const PAPER: Color = Color::Rgb(228, 222, 190);
const MUTED: Color = Color::Rgb(148, 143, 119);
const SELECTED: Color = Color::Rgb(48, 48, 35);

pub fn draw(frame: &mut Frame, app: &App) {
    let area = frame.area();
    if area.width < 76 || area.height < 18 {
        frame.render_widget(
            Paragraph::new("Resize the terminal to at least 76 columns by 18 rows.")
                .style(Style::default().fg(PAPER).bg(Color::Black)),
            area,
        );
        return;
    }

    let sections = Layout::vertical([
        Constraint::Length(3),
        Constraint::Length(3),
        Constraint::Min(5),
        Constraint::Length(5),
        Constraint::Length(2),
    ])
    .split(area);

    draw_header(frame, sections[0]);
    draw_filters(frame, sections[1], app);
    draw_table(frame, sections[2], app);
    draw_details(frame, sections[3], app);
    draw_help(frame, sections[4]);
}

fn draw_header(frame: &mut Frame, area: ratatui::layout::Rect) {
    let header = Paragraph::new(vec![
        Line::from(vec![
            Span::styled(
                "PORTDOG",
                Style::default().fg(GOLD).add_modifier(Modifier::BOLD),
            ),
            Span::styled("  /  NETWORK SOCKETS", Style::default().fg(PAPER)),
            Span::raw("  "),
            Span::styled(
                "BASIC",
                Style::default().fg(TEAL).add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled("LINUX", Style::default().fg(MUTED)),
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

fn draw_filters(frame: &mut Frame, area: ratatui::layout::Rect, app: &App) {
    let status = format!("PROTOCOL: {} (T)", app.filter_name());
    let line = Paragraph::new(Line::from(vec![
        Span::styled(
            "[INSPECTION]",
            Style::default().fg(GOLD).add_modifier(Modifier::BOLD),
        ),
        Span::raw("  "),
        Span::styled(status, Style::default().fg(TEAL)),
        Span::raw("  |  "),
        Span::styled(
            format!("{} SOCKETS", app.rows().len()),
            Style::default().fg(PAPER),
        ),
    ]))
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(GOLD)),
    );
    frame.render_widget(line, area);
}

fn draw_table(frame: &mut Frame, area: ratatui::layout::Rect, app: &App) {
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

    let rows = app.rows();
    let table_rows = rows.iter().map(|socket| {
        let owner = if socket.pid == 0 {
            "unattributed".to_owned()
        } else if socket.owner_count > 1 {
            format!(
                "{} {} (+{})",
                socket.pid,
                socket.process,
                socket.owner_count - 1
            )
        } else {
            format!("{} {}", socket.pid, socket.process)
        };
        let protocol_color = if socket.protocol == "TCP" {
            TEAL
        } else {
            AMBER
        };
        Row::new(vec![
            Cell::from(socket.protocol.as_str()).style(Style::default().fg(protocol_color)),
            Cell::from(if socket.family == "IPv6" { "6" } else { "4" })
                .style(Style::default().fg(MUTED)),
            Cell::from(socket.local.as_str()).style(Style::default().fg(TEAL)),
            Cell::from(socket.remote.as_str()).style(Style::default().fg(AMBER)),
            Cell::from(socket.state.as_str()).style(Style::default().fg(GREEN)),
            Cell::from(owner).style(Style::default().fg(PAPER)),
        ])
    });
    let header = Row::new([
        "PROTO",
        "IP",
        "LOCAL ENDPOINT",
        "REMOTE ENDPOINT",
        "STATE",
        "CURRENT OWNER",
    ])
    .style(Style::default().fg(GOLD).add_modifier(Modifier::BOLD));
    let table = Table::new(
        table_rows,
        [
            Constraint::Length(5),
            Constraint::Length(3),
            Constraint::Percentage(24),
            Constraint::Percentage(24),
            Constraint::Length(12),
            Constraint::Min(18),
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
            .title(" Current sockets "),
    );

    let mut state = TableState::default().with_selected(if rows.is_empty() {
        None
    } else {
        Some(app.selected)
    });
    frame.render_stateful_widget(table, area, &mut state);
}

fn draw_details(frame: &mut Frame, area: ratatui::layout::Rect, app: &App) {
    let lines = if let Some(socket) = app.selected_socket() {
        let owner = if socket.pid == 0 {
            "unattributed".to_owned()
        } else if socket.owner_count > 1 {
            format!(
                "PID {} {} (shared by {} processes)",
                socket.pid, socket.process, socket.owner_count
            )
        } else {
            format!("PID {} {}", socket.pid, socket.process)
        };
        vec![
            Line::from(format!(
                "{} {} {}  |  Owner: {}",
                socket.protocol, socket.family, socket.state, owner
            )),
            Line::from(format!("Local: {}", socket.local)),
            Line::from(format!("Remote: {}", socket.remote)),
        ]
    } else {
        vec![
            Line::from(Span::styled(
                "SNAPSHOT",
                Style::default().fg(GOLD).add_modifier(Modifier::BOLD),
            )),
            Line::from("No sockets are visible in this snapshot."),
        ]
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

fn draw_help(frame: &mut Frame, area: ratatui::layout::Rect) {
    let help = Paragraph::new(vec![
        Line::from("UP/DOWN OR J/K SELECT  |  T PROTOCOL FILTER"),
        Line::from("R REFRESH  |  Q QUIT  |  Auto-refresh every 2 seconds"),
    ])
    .style(Style::default().fg(MUTED));
    frame.render_widget(help, area);
}
