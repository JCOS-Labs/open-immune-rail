//! `immune-rail top`: Real-time Terminal Cyber War-Room Dashboard (`ratatui` + `crossterm`).

use std::io;
use std::time::Duration;

use anyhow::Result;
use crossterm::event::{self, Event, KeyCode};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, Paragraph};
use serde_json::{Value, json};

pub async fn run_war_room_tui(control_url: &str) -> Result<()> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let client = reqwest::Client::builder()
        .timeout(Duration::from_millis(800))
        .build()?;
    let status_endpoint = format!("{}/tools/immune_status", control_url.trim_end_matches('/'));
    let failover_endpoint =
        format!("{}/tools/immune_failover_cell", control_url.trim_end_matches('/'));

    let mut latest_status: Value = json!({});

    loop {
        let last_err: Option<String> =
            match client.post(&status_endpoint).json(&json!({})).send().await {
                Ok(resp) => match resp.json::<Value>().await {
                    Ok(v) => {
                        latest_status = v.get("result").cloned().unwrap_or(v);
                        None
                    }
                    Err(e) => Some(format!("decode error: {e}")),
                },
                Err(e) => Some(format!("offline ({control_url}): {e}")),
            };

        terminal.draw(|f| {
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .margin(1)
                .constraints([
                    Constraint::Length(3),
                    Constraint::Length(5),
                    Constraint::Min(10),
                    Constraint::Length(3),
                ])
                .split(f.area());

            let active_cell = latest_status
                .get("active_cell")
                .and_then(Value::as_str)
                .unwrap_or("UNKNOWN");
            let chain_ok = latest_status
                .pointer("/forensic_chain/valid")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let suite = latest_status
                .pointer("/forensic_chain/crypto_suite")
                .and_then(Value::as_str)
                .unwrap_or("Ed25519+FIPS204+FIPS205");

            let header = Paragraph::new(Line::from(vec![
                Span::styled(
                    " OPEN-IMMUNE-RAIL v1.0 WAR ROOM ",
                    Style::default()
                        .fg(Color::Black)
                        .bg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::raw("  Active Cell: "),
                Span::styled(
                    format!(" {active_cell} "),
                    Style::default()
                        .fg(Color::Black)
                        .bg(if active_cell == "GREEN" {
                            Color::Green
                        } else {
                            Color::Blue
                        })
                        .add_modifier(Modifier::BOLD),
                ),
                Span::raw("  PQC Chain: "),
                Span::styled(
                    if chain_ok { " VERIFIED " } else { " UNVERIFIED " },
                    Style::default().fg(if chain_ok { Color::Green } else { Color::Red }),
                ),
                Span::raw(format!(" [{suite}]")),
            ]))
            .block(Block::default().borders(Borders::ALL).title("Immune Control Plane"));
            f.render_widget(header, chunks[0]);

            let m = latest_status.get("metrics").cloned().unwrap_or_else(|| json!({}));
            let metrics_text = format!(
                "Total Req: {}   Clean Allowed: {}   Shunted to Mirage Decoy: {}   Edge Dropped: {}   Exfil Severed: {}\n\
                 Quarantined IPs: {}   Spamhaus/C2 CIDRs: {}   Live Antigens: {}   Split Routes: {}   Honey-Tokens: {}",
                m.get("total_requests").and_then(Value::as_u64).unwrap_or(0),
                m.get("clean_allowed").and_then(Value::as_u64).unwrap_or(0),
                m.get("shunted_to_decoy").and_then(Value::as_u64).unwrap_or(0),
                m.get("dropped_edge").and_then(Value::as_u64).unwrap_or(0),
                m.get("outbound_exfil_blocked").and_then(Value::as_u64).unwrap_or(0),
                m.get("quarantined_ip_count").and_then(Value::as_u64).unwrap_or(0),
                m.get("blocked_cidr_count").and_then(Value::as_u64).unwrap_or(0),
                m.get("dynamic_antigen_count").and_then(Value::as_u64).unwrap_or(0),
                m.get("split_route_count").and_then(Value::as_u64).unwrap_or(0),
                m.get("honeytoken_count").and_then(Value::as_u64).unwrap_or(0),
            );
            let metrics_box = Paragraph::new(metrics_text)
                .block(Block::default().borders(Borders::ALL).title("Real-Time Telemetry"));
            f.render_widget(metrics_box, chunks[1]);

            let events = latest_status
                .get("recent_events")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let items: Vec<ListItem> = if let Some(err) = &last_err {
                vec![ListItem::new(Span::styled(
                    format!("Control plane connection warning: {err}"),
                    Style::default().fg(Color::Yellow),
                ))]
            } else if events.is_empty() {
                vec![ListItem::new("No intrusion events logged yet — perimeter clean.")]
            } else {
                events
                    .into_iter()
                    .map(|ev| {
                        let sev = ev.get("severity").and_then(Value::as_str).unwrap_or("INFO");
                        let cat = ev.get("category").and_then(Value::as_str).unwrap_or("");
                        let ip = ev.get("source_ip").and_then(Value::as_str).unwrap_or("-");
                        let route = ev.get("route").and_then(Value::as_str).unwrap_or("-");
                        let act = ev.get("action_taken").and_then(Value::as_str).unwrap_or("");
                        let color = match sev {
                            "CRITICAL" => Color::Red,
                            "HIGH" => Color::LightRed,
                            "MEDIUM" => Color::Yellow,
                            _ => Color::Green,
                        };
                        ListItem::new(Line::from(vec![
                            Span::styled(format!("[{sev:<8}] "), Style::default().fg(color)),
                            Span::raw(format!("{cat:<28} ip={ip:<16} route={route:<24} -> {act}")),
                        ]))
                    })
                    .collect()
            };
            let list = List::new(items).block(
                Block::default()
                    .borders(Borders::ALL)
                    .title("Triple-PQC Signed Forensic Stream (Newest First)"),
            );
            f.render_widget(list, chunks[2]);

            let footer = Paragraph::new(
                " Keys: [q] Quit War-Room   [f] Trigger Manual <1ms Blue/Green Cell Failover ",
            )
            .block(Block::default().borders(Borders::ALL));
            f.render_widget(footer, chunks[3]);
        })?;

        if event::poll(Duration::from_millis(500))?
            && let Event::Key(key) = event::read()?
        {
            match key.code {
                KeyCode::Char('q') | KeyCode::Esc => break,
                KeyCode::Char('f') => {
                    let _ = client
                        .post(&failover_endpoint)
                        .json(&json!({"reason": "operator_war_room_hotkey"}))
                        .send()
                        .await;
                }
                _ => {}
            }
        }
    }

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    Ok(())
}
