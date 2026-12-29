use super::*;

use lantern_agent::intent;
use lantern_core::config::Config;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Clear, List, ListItem, ListState, Paragraph, Wrap};
use ratatui::Frame;

fn centered(area: Rect, width: u16, height: u16) -> Rect {
    let w = width.min(area.width.saturating_sub(4));
    let h = height.min(area.height.saturating_sub(2));
    Rect {
        x: area.x + (area.width.saturating_sub(w)) / 2,
        y: area.y + (area.height.saturating_sub(h)) / 2,
        width: w,
        height: h,
    }
}

pub(crate) fn palette_window(sel: usize, len: usize, visible: usize) -> (usize, usize) {
    let visible = visible.max(1);
    if len <= visible {
        return (0, len);
    }
    let sel = sel.min(len.saturating_sub(1));
    let offset = if sel < visible {
        0
    } else {
        (sel + 1 - visible).min(len - visible)
    };
    (offset, (offset + visible).min(len))
}

pub(crate) fn palette_geometry(
    area: Rect,
    composer: Rect,
    n: usize,
    sel: usize,
    sidebar_w: u16,
) -> (Rect, usize, usize, usize) {
    let narrow = area.width < 72;
    let max_h = area
        .height
        .saturating_sub(if narrow { 5 } else { 9 })
        .max(4);
    let h = ((n as u16).saturating_add(2)).clamp(4, max_h);
    let width = if narrow {
        area.width.saturating_sub(2)
    } else {
        composer
            .width
            .saturating_sub(sidebar_w)
            .saturating_sub(2)
            .min(88)
    };
    let rect = Rect {
        x: if narrow { area.x + 1 } else { composer.x + 1 },
        y: composer
            .y
            .saturating_sub(h + 1)
            .max(area.y + if narrow { 1 } else { 2 }),
        width,
        height: h,
    };
    let inner_h = rect.height.saturating_sub(2) as usize;
    let (offset, end) = palette_window(sel, n, inner_h);
    (rect, offset, end, inner_h)
}

pub(crate) fn draw_file_suggest(ui: &mut Ui, frame: &mut Frame, area: Rect, composer: Rect) {
    let matches = ui.file_matches();
    let n = matches.len();
    let sel = ui.file_sel.min(n.saturating_sub(1));
    let narrow = area.width < 72;
    let (rect, offset, end, _inner_h) =
        palette_geometry(area, composer, n.max(1), sel, sidebar_width(ui, area));
    let title = if n == 0 {
        "files · no matches".to_string()
    } else if narrow {
        format!("files {}/{}", sel + 1, n)
    } else {
        format!("files · {}-{} of {n}", offset + 1, end)
    };
    let hint = if narrow {
        " ↑↓ · Enter insert "
    } else {
        " ↑↓ choose · Enter/Tab insert · Esc close "
    };
    frame.render_widget(Clear, rect);
    let block = panel(&title).title_bottom(Span::styled(hint, Style::default().fg(DIM)));
    let inner = block.inner(rect);
    frame.render_widget(block, rect);
    if n == 0 {
        frame.render_widget(
            Paragraph::new(Span::styled(
                " no matching files",
                Style::default().fg(MUTED),
            )),
            inner,
        );
        return;
    }
    let rows: Vec<ListItem> = matches
        .iter()
        .enumerate()
        .map(|(_, (path, is_dir))| {
            let label = if *is_dir {
                format!("{path}/")
            } else {
                path.clone()
            };
            ListItem::new(Line::from(Span::styled(
                format!(" @{label}"),
                if *is_dir { ACCENT } else { TEXT },
            )))
        })
        .collect();
    let list = List::new(rows)
        .style(Style::default().bg(PANEL_BG))
        .highlight_style(
            Style::default()
                .bg(Color::Rgb(25, 64, 80))
                .fg(Color::Rgb(236, 250, 255))
                .add_modifier(Modifier::BOLD),
        );
    let mut state = ListState::default()
        .with_selected(Some(sel))
        .with_offset(offset);
    frame.render_stateful_widget(list, inner, &mut state);
}

pub(crate) fn draw_palette(ui: &Ui, frame: &mut Frame, area: Rect, composer: Rect) {
    let items = palette_matches(palette_query(ui));
    let n = items.len();
    let sel = ui.palette_sel.min(n.saturating_sub(1));
    let narrow = area.width < 72;
    let (rect, offset, end, _inner_h) =
        palette_geometry(area, composer, n, sel, sidebar_width(ui, area));
    let title = if n == 0 {
        "commands · no matches".to_string()
    } else if narrow {
        format!("commands {}/{}", sel + 1, n)
    } else {
        format!("commands · {}-{} of {n}", offset + 1, end)
    };
    let hint = if narrow {
        " ↑↓ · Enter complete "
    } else {
        " ↑↓ choose · Tab complete · Enter run "
    };

    frame.render_widget(Clear, rect);
    let block = panel(&title).title_bottom(Span::styled(hint, Style::default().fg(DIM)));
    let inner = block.inner(rect);
    frame.render_widget(block, rect);
    if n == 0 {
        frame.render_widget(
            Paragraph::new(Span::styled(
                " no matching command",
                Style::default().fg(MUTED),
            )),
            inner,
        );
        return;
    }

    let rows: Vec<ListItem> = items
        .iter()
        .map(|i| {
            let c = &COMMANDS[*i];
            if narrow {
                ListItem::new(Line::from(Span::styled(
                    format!(" /{}", c.name),
                    Style::default().fg(ACCENT),
                )))
            } else {
                ListItem::new(Line::from(vec![
                    Span::styled(format!(" /{:<18}", c.name), Style::default().fg(ACCENT)),
                    Span::styled(
                        format!(" {}", c.desc),
                        Style::default().fg(Color::Rgb(210, 218, 228)),
                    ),
                ]))
            }
        })
        .collect();
    let list = List::new(rows)
        .style(Style::default().bg(PANEL_BG))
        .highlight_style(
            Style::default()
                .bg(Color::Rgb(25, 64, 80))
                .fg(Color::Rgb(236, 250, 255))
                .add_modifier(Modifier::BOLD),
        );
    let mut state = ListState::default()
        .with_selected(Some(sel))
        .with_offset(offset);
    frame.render_stateful_widget(list, inner, &mut state);
}

pub(crate) fn draw_session_picker(ui: &Ui, frame: &mut Frame, area: Rect, composer: Rect) {
    let Some(picker) = &ui.session_picker else {
        return;
    };
    let filtered = picker.filtered();
    let n = filtered.len();
    let sel = picker.sel.min(n.saturating_sub(1));
    let narrow = area.width < 72;
    let max_h = area
        .height
        .saturating_sub(if narrow { 5 } else { 9 })
        .max(4);
    let h = ((n as u16).saturating_add(2)).clamp(4, max_h);
    let sidebar_w = if area.width >= 92 && area.height >= 18 {
        if area.width >= 128 {
            38
        } else {
            32
        }
    } else {
        0
    };
    let width = if narrow {
        area.width.saturating_sub(2)
    } else {
        composer
            .width
            .saturating_sub(sidebar_w)
            .saturating_sub(2)
            .min(96)
    };
    let rect = Rect {
        x: if narrow { area.x + 1 } else { composer.x + 1 },
        y: composer
            .y
            .saturating_sub(h + 1)
            .max(area.y + if narrow { 1 } else { 2 }),
        width,
        height: h,
    };
    let inner_h = rect.height.saturating_sub(2) as usize;
    let (offset, _) = palette_window(sel, n, inner_h);
    let title = if n == 0 {
        "sessions · none".to_string()
    } else if narrow {
        format!("sessions {}/{} · {}", sel + 1, n, clip(&picker.query, 16))
    } else if picker.query.trim().is_empty() {
        format!("sessions · {}/{}", sel + 1, n)
    } else {
        format!(
            "sessions · {}/{} · filter \"{}\"",
            sel + 1,
            n,
            clip(picker.query.trim(), 24)
        )
    };
    let hint = if picker.confirm_delete {
        " press d again to delete · Esc cancels "
    } else if narrow {
        " type to filter · ↑↓ · Enter · n · d "
    } else {
        " type to filter · ↑↓ · Enter switch · n new · d delete · Esc "
    };
    frame.render_widget(Clear, rect);
    let block = panel(&title).title_bottom(Span::styled(
        hint,
        Style::default().fg(if picker.confirm_delete { RED } else { DIM }),
    ));
    let inner = block.inner(rect);
    frame.render_widget(block, rect);
    if n == 0 {
        frame.render_widget(
            Paragraph::new(Span::styled(" no sessions yet", Style::default().fg(MUTED))),
            inner,
        );
        return;
    }
    let rows: Vec<ListItem> = filtered
        .iter()
        .map(|s| {
            let current = if s.id == ui.session_row.id { "*" } else { " " };
            let tight = rect.width < 78;
            let date = lantern_core::timeutil::rfc3339(s.updated_at);
            let date = date
                .get(..16)
                .map(|d| d.replace('T', " "))
                .unwrap_or_else(|| date.clone());
            if narrow {
                ListItem::new(Line::from(Span::styled(
                    format!("{current} {}", clip(&s.title, 30)),
                    Style::default().fg(ACCENT),
                )))
            } else if tight {
                ListItem::new(Line::from(vec![
                    Span::styled(format!("{current} "), Style::default().fg(ACCENT)),
                    Span::styled(
                        format!("{:<34}", clip(&s.title, 34)),
                        Style::default().fg(ACCENT),
                    ),
                    Span::styled(date, Style::default().fg(DIM)),
                ]))
            } else {
                ListItem::new(Line::from(vec![
                    Span::styled(format!("{current} "), Style::default().fg(ACCENT)),
                    Span::styled(
                        format!("{:<34}", clip(&s.title, 34)),
                        Style::default().fg(ACCENT),
                    ),
                    Span::styled(
                        format!("{:<25}", clip(&s.id, 24)),
                        Style::default().fg(MUTED),
                    ),
                    Span::styled(date, Style::default().fg(DIM)),
                ]))
            }
        })
        .collect();
    let list = List::new(rows)
        .style(Style::default().bg(PANEL_BG))
        .highlight_style(
            Style::default()
                .bg(Color::Rgb(25, 64, 80))
                .fg(Color::Rgb(236, 250, 255))
                .add_modifier(Modifier::BOLD),
        );
    let mut state = ListState::default()
        .with_selected(Some(sel))
        .with_offset(offset);
    frame.render_stateful_widget(list, inner, &mut state);
}

pub(crate) fn draw_approval(ui: &Ui, frame: &mut Frame, area: Rect) {
    let Some((sel, _)) = &ui.approval else { return };
    let narrow = area.width < 60;
    let stage = Rect {
        x: area.x,
        y: area.y + 2,
        width: area.width,
        height: area.height.saturating_sub(6),
    };
    frame.render_widget(Clear, stage);
    frame.render_widget(Block::default().style(Style::default().bg(PANEL_BG)), stage);
    let rect = centered(stage, 68, if narrow { 12 } else { 10 });
    frame.render_widget(Clear, rect);
    let block = panel("active testing requested")
        .border_style(Style::default().fg(RED))
        .title(Span::styled(
            " active testing requested ",
            Style::default().fg(RED).add_modifier(Modifier::BOLD),
        ));
    let inner = block.inner(rect);
    frame.render_widget(block, rect);
    let allow = if *sel == 0 {
        Style::default()
            .bg(RED)
            .fg(Color::White)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(MUTED)
    };
    let deny = if *sel == 1 {
        Style::default()
            .bg(GREEN)
            .fg(Color::Black)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(MUTED)
    };
    let mut lines = vec![
        Line::from(Span::styled(
            if narrow {
                "Gated tools were requested."
            } else {
                "This instruction asks for gated tools, but the session is recon-only."
            },
            Style::default().fg(Color::White),
        )),
        Line::from(Span::styled(
            "Allow once for this flow, or keep recon (Esc denies).",
            Style::default().fg(MUTED),
        )),
        Line::default(),
    ];
    if narrow {
        lines.push(Line::from(Span::styled("  [1] Allow once  ", allow)));
        lines.push(Line::from(Span::styled("  [2] Deny        ", deny)));
        lines.push(Line::from(Span::styled(
            "  ←/→ · Enter · Esc",
            Style::default().fg(DIM),
        )));
    } else {
        lines.push(Line::from(vec![
            Span::styled("  [1] Allow once  ", allow),
            Span::raw("    "),
            Span::styled("  [2] Deny  ", deny),
        ]));
        lines.push(Line::from(Span::styled(
            "  ←/→ choose · Enter confirm · Esc deny",
            Style::default().fg(DIM),
        )));
    }
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }), inner);
}

pub(crate) fn draw_help(ui: &Ui, frame: &mut Frame, area: Rect) {

    let stage = Rect {
        x: area.x,
        y: area.y + 2,
        width: area.width,
        height: area.height.saturating_sub(6),
    };

    frame.render_widget(Clear, stage);
    frame.render_widget(Block::default().style(Style::default().bg(PANEL_BG)), stage);
    let rect = centered(stage, 82, 24);
    frame.render_widget(Clear, rect);
    let block = panel("help").title_bottom(hints(&[("↑↓", "scroll"), ("Esc", "close")]));
    let inner = block.inner(rect);
    frame.render_widget(block, rect);

    let heading = |text: &str| {
        Line::from(vec![
            Span::styled(" ▸ ", Style::default().fg(DIM)),
            Span::styled(
                text.to_string(),
                Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
            ),
        ])
    };
    let row = |cmd: &str, desc: &str| {
        Line::from(vec![
            Span::styled(format!("   /{:<24} ", cmd), Style::default().fg(ACCENT)),
            Span::styled(desc.to_string(), Style::default().fg(MUTED)),
        ])
    };
    let plain = |text: &str| Line::from(Span::styled(text.to_string(), Style::default().fg(MUTED)));
    let lines = vec![
        heading("SESSION"),
        row("target <host>", "set the target"),
        row("scope <spec>", "hosts, CIDRs, domains (comma separated)"),
        row("roles <list>", "researcher, pentester, coder, reflector"),
        row("offensive on|off", "gated tools for this session"),
        row("dry-run on|off", "scripted provider, nothing spent"),
        row("steps <n>", "cap steps per role"),
        row(
            "auto on|off",
            "autonomous goal/intent loop for new instructions",
        ),
        row("new [title]", "start a fresh session (history is kept)"),
        row("sessions", "switch sessions (aliases /resume, /continue)"),
        row("rename <title>", "rename the current session"),
        row("delete-session [id]", "delete a session transcript"),
        Line::default(),
        heading("MODEL"),
        row("model [provider:model]", "show or switch"),
        row("models", "live provider model lists"),
        row("effort [level]", "off…max, or default"),
        Line::default(),
        heading("DATA"),
        row(
            "flows / reports",
            "recorded flows and published report files",
        ),
        row("memory / skills", "what the agent has learned and can do"),
        row(
            "status / delete / clear",
            "session state, removal and transcript reset",
        ),
        Line::default(),
        heading("KEYS"),
        plain("   Type anything and press Enter — target/scope are inferred;"),
        plain("   plain questions are answered without starting a flow."),
        plain("   Enter send · alt+enter follow-up · alt+↑ dequeue queued"),
        plain("   While running: Enter steers the next model step."),
        plain("   Esc abort (queued text returns to the editor) · 2×Esc sessions"),
        plain("   ^C clear draft, again to exit · ^D fwd-delete, empty exits"),
        plain("   ^U delete to line start · ^K to line end · ^Y yank · alt+Y cycle"),
        plain("   ^- undo · ^G external editor · ^O expand tools · ^T thinking"),
        plain("   ^X copy answer · ^P cycle model · ^L model · ^Z suspend"),
        plain("   ^] jump-to-char · ^P/^Shift^P models · ^ShiftF search · ^↑↓ prompts"),
        plain("   ↑↓ history / palette · PgUp PgDn scroll · End follow"),
        plain("   !cmd runs a shell command, !! keeps its output out of the prompt"),
        plain("   @file mentions insert paths · Paste inserts, never sends"),
        plain("   /hotkeys lists bindings (rebind in keybindings.json) · ? / F1 help"),
        Line::default(),
        Line::from(Span::styled(
            "   Esc or Enter closes this panel",
            Style::default().fg(DIM),
        )),
    ];
    let view = inner.height as usize;
    let max_scroll = lines.len().saturating_sub(view);
    let scroll = ui.help_scroll.min(max_scroll);
    frame.render_widget(
        Paragraph::new(lines)
            .scroll((scroll.min(u16::MAX as usize) as u16, 0))
            .wrap(Wrap { trim: false }),
        inner,
    );
}

pub(crate) fn degraded_note(config: &Config, dry_run: bool) -> Option<String> {
    if config.degraded() && !dry_run {
        let key_env = lantern_core::providers::by_id(&config.llm.provider)
            .and_then(|p| p.key_env)
            .unwrap_or("LANTERN_LLM_API_KEY");
        return Some(format!(
            "no generation key: export {key_env} (or `lantern setup`), or /dry-run on"
        ));
    }
    None
}
