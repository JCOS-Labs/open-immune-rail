//! `immune-rail top`: Real-time Terminal Cyber War-Room Dashboard (`ratatui` + `crossterm`).

use std::io;
use std::time::Duration;

use anyhow::Result;
use crossterm::event::{self, Event, KeyCode, KeyEventKind};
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
    let parsed = reqwest::Url::parse(control_url)?;
    anyhow::ensure!(
        parsed.scheme() == "http"
            && parsed.path() == "/"
            && parsed.username().is_empty()
            && parsed.password().is_none()
            && parsed.query().is_none()
            && parsed.fragment().is_none(),
        "use a local HTTP control address"
    );
    crate::server::local_bind(
        control_url
            .strip_prefix("http://")
            .unwrap_or("")
            .trim_end_matches('/'),
    )?;
    let token = crate::server::control_secret()?;
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_millis(800))
        .build()?;
    let status_endpoint = format!("{}/tools/immune_status", control_url.trim_end_matches('/'));
    let failover_endpoint = format!(
        "{}/tools/immune_failover_cell",
        control_url.trim_end_matches('/')
    );

    let mut pending: Option<&str> = None;
    let mut notice = "";
    let mut latest_status: Value = json!({});

    loop {
        let last_err: Option<String> = match client
            .post(&status_endpoint)
            .bearer_auth(&token)
            .json(&json!({}))
            .send()
            .await
        {
            Ok(resp) if !resp.status().is_success() => {
                Some(format!("status request failed: {}", resp.status()))
            }
            Ok(resp) => match resp.json::<Value>().await {
                Ok(v) => {
                    latest_status = v.get("result").cloned().unwrap_or(v);
                    None
                }
                Err(e) => Some(format!("decode error: {e}")),
            },
            Err(e) => Some(format!("offline ({control_url}): {e}")),
        };

        if last_err.is_some() {
            latest_status = json!({});
        }
        let target = match latest_status.get("active_cell").and_then(Value::as_str) {
            Some("BLUE") => Some("GREEN"),
            Some("GREEN") => Some("BLUE"),
            _ => None,
        };
        if pending != target {
            pending = None;
        }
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
                vec![ListItem::new("No recent events available.")]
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
                    .title("Recent local ledger events"),
            );
            f.render_widget(list, chunks[2]);

            let prompt = match pending {
                Some(dest) => format!(" Override to {dest} WITHOUT health checks? [y] confirm, other keys cancel"),
                None => format!(" [q] Quit   [f] Manual switch   {notice}"),
            };
            let footer = Paragraph::new(prompt).block(Block::default().borders(Borders::ALL));
            f.render_widget(footer, chunks[3]);
        })?;

        if event::poll(Duration::from_millis(500))?
            && let Event::Key(key) = event::read()?
        {
            if key.kind != KeyEventKind::Press {
                continue;
            }
            let armed = pending.take();
            match key.code {
                KeyCode::Char('q') | KeyCode::Esc => break,
                KeyCode::Char('f') => {
                    pending = target;
                    notice = "";
                }
                KeyCode::Char('y') if armed.is_some() => {
                    let result = client
                        .post(&failover_endpoint)
                        .bearer_auth(&token)
                        .json(&json!({"target":armed, "reason": "confirmed_operator_override"}))
                        .send()
                        .await;
                    let observed = match result {
                        Ok(resp) if resp.status().is_success() => resp.json::<Value>().await.ok(),
                        _ => None,
                    };
                    notice = if observed
                        .as_ref()
                        .and_then(|v| v.pointer("/result/active_cell"))
                        .and_then(Value::as_str)
                        == armed
                    {
                        "Destination confirmed."
                    } else {
                        "Outcome unknown. Check active cell."
                    };
                }
                _ => {
                    notice = "";
                }
            }
        }
    }

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    Ok(())
}
