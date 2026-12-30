use super::*;

use crate::markdown::{self, StyledLine};
use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, BorderType, Borders, Clear, Paragraph, Scrollbar, ScrollbarOrientation, ScrollbarState,
    Wrap,
};
use unicode_width::UnicodeWidthStr;

fn markdown_theme() -> markdown::Theme {
    markdown::Theme {
        text: TEXT,
        heading: ACCENT,
        accent: ACCENT,
        code: GREEN,
        code_bg: CODE_BG,
        muted: MUTED,
        link: LINK,
    }
}

pub(crate) fn wrap_line(line: &str, width: usize) -> Vec<String> {
    let width = width.max(1);
    if UnicodeWidthStr::width(line) <= width {
        return vec![line.to_string()];
    }
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut cur_w = 0usize;
    for word in line.split(' ') {
        let w = UnicodeWidthStr::width(word);
        let add = if cur.is_empty() { w } else { w + 1 };
        if cur_w + add > width && !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
            cur_w = 0;
        }
        if !cur.is_empty() {
            cur.push(' ');
            cur_w += 1;
        }
        out_word(&mut cur, &mut cur_w, word, w, width);
    }
    if !cur.is_empty() || out.is_empty() {
        out.push(cur);
    }
    out
}

fn out_word(cur: &mut String, cur_w: &mut usize, word: &str, w: usize, width: usize) {
    if w <= width {
        cur.push_str(word);
        *cur_w += w;
        return;
    }
    for c in word.chars() {
        let cw = unicode_width::UnicodeWidthChar::width(c).unwrap_or(1);
        if *cur_w + cw > width {
            break;
        }
        cur.push(c);
        *cur_w += cw;
    }
}

pub(crate) fn panel(title: &str) -> Block<'_> {
    Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(DIM))
        .title(Span::styled(
            format!(" {title} "),
            Style::default().fg(MUTED).add_modifier(Modifier::BOLD),
        ))
}

fn mode_badge(ui: &Ui) -> Span<'static> {
    if ui.session.dry_run {
        Span::styled(
            " DRY-RUN ",
            Style::default()
                .fg(Color::Black)
                .bg(AMBER)
                .add_modifier(Modifier::BOLD),
        )
    } else if ui.session.offensive {
        Span::styled(
            " ACTIVE ",
            Style::default()
                .fg(Color::White)
                .bg(RED)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled(
            " RECON ",
            Style::default()
                .fg(Color::Black)
                .bg(GREEN)
                .add_modifier(Modifier::BOLD),
        )
    }
}

pub(crate) fn spinner(tick: usize) -> &'static str {
    const FRAMES: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
    FRAMES[tick % FRAMES.len()]
}

pub(crate) fn sidebar_width(ui: &Ui, area: Rect) -> u16 {
    let show = (ui.sidebar || area.width >= 160) && area.height >= 18;
    if !show {
        0
    } else if area.width >= 128 {
        38
    } else {
        32
    }
}

pub(crate) fn draw(ui: &mut Ui, frame: &mut Frame) {
    let area = frame.area();
    ui.last_area = area;

    frame.render_widget(Clear, area);
    frame.render_widget(Block::default().style(Style::default().bg(PANEL_BG)), area);

    let compact = area.width < 72;
    let sidebar_w = sidebar_width(ui, area);
    let header_h = if compact { 1 } else { 2 };
    let composer_h = composer_height(ui, area.width, area.height);

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(header_h),
            Constraint::Fill(1),
            Constraint::Length(1),
            Constraint::Length(composer_h),
        ])
        .split(area);

    draw_header(ui, frame, rows[0], compact);

    let main = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Fill(1), Constraint::Length(sidebar_w)])
        .split(rows[1]);
    let transcript_area = Rect {
        x: main[0].x,
        y: main[0].y,
        width: main[0].width.saturating_sub(1),
        height: main[0].height,
    };
    draw_transcript(ui, frame, transcript_area, compact);
    if sidebar_w > 0 {
        draw_sidebar(ui, frame, main[1]);
    }

    draw_activity(ui, frame, rows[2], compact);
    ui.last_composer = rows[3];
    let cursor = draw_composer(ui, frame, rows[3], compact);

    if ui.show_help {
        draw_help(ui, frame, area);
    } else if ui.approval.is_some() {
        draw_approval(ui, frame, area);
    } else if ui.session_picker.is_some() {
        draw_session_picker(ui, frame, area, rows[3]);
    } else if ui.palette_open() {
        draw_palette(ui, frame, area, rows[3]);
    } else if ui.file_suggestion_open() {
        draw_file_suggest(ui, frame, area, rows[3]);
    }

    if !ui.show_help && ui.approval.is_none() {
        if let Some((x, y)) = cursor {
            frame.set_cursor_position((x, y));
        }
    }
}

fn key_hint(key: &str, action: &str) -> Vec<Span<'static>> {
    vec![
        Span::styled(
            format!(" {key} "),
            Style::default()
                .fg(ACCENT)
                .bg(KEY_BG)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(format!(" {action}  "), Style::default().fg(MUTED)),
    ]
}

pub(crate) fn hints(items: &[(&str, &str)]) -> Line<'static> {
    let mut spans = Vec::new();
    for (key, action) in items {
        spans.extend(key_hint(key, action));
    }
    Line::from(spans)
}

fn draw_header(ui: &Ui, frame: &mut Frame, area: Rect, compact: bool) {
    let running = ui.run.as_ref().map(|r| {
        (
            r.started.elapsed().as_secs(),
            r.role.clone(),
            r.tokens_in + r.tokens_out,
        )
    });

    if compact {
        let mut spans = vec![
            Span::styled(
                " ◆ ",
                Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                "LANTERN",
                Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
            ),
            Span::raw(" "),
            mode_badge(ui),
        ];
        if ui.autonomous {
            spans.push(Span::styled(
                " AUTO ",
                Style::default()
                    .fg(Color::Black)
                    .bg(ACCENT)
                    .add_modifier(Modifier::BOLD),
            ));
        }
        if let Some(view) = &ui.worker_view {
            spans.push(Span::styled(
                format!(" ▸ {} ", clip(view, 22)),
                Style::default()
                    .fg(Color::Black)
                    .bg(AMBER)
                    .add_modifier(Modifier::BOLD),
            ));
            spans.push(Span::styled(" esc=main ", Style::default().fg(MUTED)));
        }
        if area.width < 54 {
            if let Some(target) = &ui.session.target {
                spans.push(Span::styled(
                    format!(" {}", clip(target, 26)),
                    Style::default().fg(ACCENT),
                ));
            } else {
                spans.push(Span::styled(
                    format!(" {}", clip(&ui.model, 18)),
                    Style::default().fg(MUTED),
                ));
            }
        } else {
            spans.push(Span::styled(
                format!("  {}", clip(&ui.model, 20)),
                Style::default().fg(Color::White),
            ));
            if let Some(target) = &ui.session.target {
                spans.push(Span::styled(
                    format!("  {target}"),
                    Style::default().fg(ACCENT),
                ));
            }
        }
        if let Some(view) = &ui.worker_view {
                spans.push(Span::styled(
                format!("  ▸ {} — esc=main", clip(view, 24)),
                Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
            ));
        }
        if let Some((secs, role, _)) = &running {
            spans.push(Span::styled(
                format!(
                    "  {} {} {:02}:{:02}",
                    spinner(ui.tick),
                    role,
                    secs / 60,
                    secs % 60
                ),
                Style::default().fg(AMBER),
            ));
        } else if ui.streaming || ui.streaming_thinking {
            spans.push(Span::styled(
                format!(
                    "  {} streaming · {} chars",
                    spinner(ui.tick),
                    streaming_chars(ui)
                ),
                Style::default().fg(AMBER),
            ));
        }
        frame.render_widget(
            Paragraph::new(Line::from(spans)).style(Style::default().bg(PANEL_BG)),
            Rect {
                x: area.x,
                y: area.y,
                width: area.width,
                height: 1,
            },
        );
        return;
    }

    let mut left = vec![
        Span::styled(
            " ◆ LANTERN",
            Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!(" v{}", env!("CARGO_PKG_VERSION")),
            Style::default().fg(DIM),
        ),
        Span::styled("   ", Style::default()),
        Span::styled(
            format!("{}:{}", ui.provider, ui.model),
            Style::default().fg(Color::Rgb(226, 232, 240)),
        ),
        Span::styled(
            format!(
                "#{}",
                ui.effort
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "default".into())
            ),
            Style::default().fg(AMBER),
        ),
    ];
    if let Some(view) = &ui.worker_view {
        left.push(Span::styled(
            format!("  ▸ {} — esc=main", clip(view, 24)),
            Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
        ));
    }
    if ui.session_row.title != "Untitled" && area.width >= 150 {
        left.push(Span::styled("   ", Style::default()));
        left.push(Span::styled(
            format!("· {}", clip(&ui.session_row.title, 28)),
            Style::default().fg(MUTED),
        ));
    }

    let mut right = vec![mode_badge(ui)];
    if ui.autonomous {
        right.push(Span::styled(
            " AUTO ",
            Style::default()
                .fg(Color::Black)
                .bg(ACCENT)
                .add_modifier(Modifier::BOLD),
        ));
    }
    if ui.session.offensive && !ui.session.dry_run {
        right.push(Span::styled(" gated ", Style::default().fg(RED)));
    }
    match running {
        Some((secs, role, tokens)) => {
            right.push(Span::styled(
                format!(" {} {} ", spinner(ui.tick), clip(&role, 12)),
                Style::default()
                    .fg(AMBER)
                    .bg(KEY_BG)
                    .add_modifier(Modifier::BOLD),
            ));
            right.push(Span::styled(
                format!(
                    " {:02}:{:02} · {:.1}k tok ",
                    secs / 60,
                    secs % 60,
                    tokens as f64 / 1000.0
                ),
                Style::default().fg(MUTED),
            ));
        }
        None if ui.streaming || ui.streaming_thinking => right.push(Span::styled(
            format!(
                " {} streaming · {} chars ",
                spinner(ui.tick),
                streaming_chars(ui)
            ),
            Style::default()
                .fg(AMBER)
                .bg(KEY_BG)
                .add_modifier(Modifier::BOLD),
        )),
        None => right.push(Span::styled(
            " idle ",
            Style::default().fg(MUTED).bg(KEY_BG),
        )),
    }

    let right_line = Line::from(right).alignment(Alignment::Right);
    let right_w = right_line.width().min(area.width as usize / 2) as u16;
    let left_w = area.width.saturating_sub(right_w);
    frame.render_widget(
        Paragraph::new(Line::from(left)).style(Style::default().bg(PANEL_BG)),
        Rect {
            x: area.x,
            y: area.y,
            width: left_w,
            height: 1,
        },
    );
    frame.render_widget(
        Paragraph::new(right_line).style(Style::default().bg(PANEL_BG)),
        Rect {
            x: area.x + left_w,
            y: area.y,
            width: right_w,
            height: 1,
        },
    );

    let target = ui
        .session
        .target
        .clone()
        .unwrap_or_else(|| "not set".into());
    let scope = ui.session.scope.clone().unwrap_or_else(|| "not set".into());
    let (roles, steps) = if ui.autonomous {
        (
            "goal/intent engine".to_string(),
            "2 workers · 6 rounds".to_string(),
        )
    } else {
        (
            ui.session
                .roles
                .clone()
                .unwrap_or_else(|| "full pipeline".into()),
            ui.session
                .steps
                .map(|s| format!("≤{s}/role"))
                .unwrap_or_else(|| "role defaults".into()),
        )
    };
    let label = Style::default().fg(DIM);
    let value = Style::default().fg(Color::Rgb(214, 222, 232));
    let line2 = Line::from(vec![
        Span::styled("  target ", label),
        Span::styled(clip(&target, 42), Style::default().fg(ACCENT)),
        Span::styled("   scope ", label),
        Span::styled(clip(&scope, 42), value),
        Span::styled("   roles ", label),
        Span::styled(clip(&roles, 32), Style::default().fg(MUTED)),
        Span::styled("   steps ", label),
        Span::styled(steps, Style::default().fg(MUTED)),
    ]);
    frame.render_widget(
        Paragraph::new(line2).style(Style::default().bg(PANEL_BG)),
        Rect {
            x: area.x,
            y: area.y + 1,
            width: area.width,
            height: 1,
        },
    );
}

pub(crate) struct WrapCache {
    pub(crate) width: usize,
    compact: bool,
    body_w: usize,

    hashes: Vec<u64>,
    pieces: Vec<Vec<StyledLine>>,
    blank_after: Vec<bool>,
    total: usize,
}

fn kind_code(kind: Kind) -> u8 {
    match kind {
        Kind::User => 0,
        Kind::Assistant => 1,
        Kind::System => 2,
        Kind::Tool => 3,
        Kind::Success => 4,
        Kind::Error => 5,
        Kind::Finding => 6,
        Kind::Intent => 7,
        Kind::Fact => 8,
        Kind::Plan => 9,
        Kind::Worker => 10,
        Kind::Proof => 11,
        Kind::Goal => 12,
        Kind::Retest => 13,
        Kind::Thinking => 15,
        Kind::Steer => 14,
    }
}

fn status_code(status: Status) -> u8 {
    match status {
        Status::Idle => 0,
        Status::Running => 1,
        Status::Done => 2,
        Status::Failed => 3,
    }
}

fn fnv1a(hash: &mut u64, bytes: &[u8]) {
    for &b in bytes {
        *hash ^= u64::from(b);
        *hash = hash.wrapping_mul(0x100_0000_01b3);
    }
}

fn hash_str(hash: &mut u64, value: &str) {
    fnv1a(hash, value.as_bytes());

    fnv1a(hash, &[0xff]);
}

fn hash_opt_str(hash: &mut u64, value: Option<&str>) {
    match value {
        Some(value) => {
            fnv1a(hash, &[1]);
            hash_str(hash, value);
        }
        None => fnv1a(hash, &[0]),
    }
}

pub(crate) fn entry_fingerprint(entry: &Entry) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    fnv1a(&mut h, &[kind_code(entry.kind), status_code(entry.status)]);
    hash_opt_str(&mut h, entry.tag.as_deref());

    fnv1a(&mut h, &(entry.text.len() as u64).to_le_bytes());
    let bytes = entry.text.as_bytes();
    if bytes.len() <= 128 {
        fnv1a(&mut h, bytes);
    } else {
        fnv1a(&mut h, &bytes[..64]);
        fnv1a(&mut h, &bytes[bytes.len() - 64..]);
        let mid = bytes.len() / 2;
        fnv1a(
            &mut h,
            &bytes[mid.saturating_sub(32)..(mid + 32).min(bytes.len())],
        );
    }
    fnv1a(
        &mut h,
        &entry
            .full
            .as_ref()
            .map_or(0u64, |f| f.len() as u64)
            .to_le_bytes(),
    );
    hash_opt_str(&mut h, entry.meta.worker.as_deref());
    hash_opt_str(&mut h, entry.meta.tool.as_deref());
    hash_opt_str(&mut h, entry.meta.target.as_deref());
    fnv1a(
        &mut h,
        &entry.meta.duration_ms.unwrap_or(u64::MAX).to_le_bytes(),
    );
    fnv1a(&mut h, &entry.meta.id.unwrap_or(i64::MIN).to_le_bytes());
    hash_opt_str(&mut h, entry.meta.severity.as_deref());
    hash_opt_str(&mut h, entry.meta.detail.as_deref());
    h
}

fn cache_total(cache: &WrapCache) -> usize {
    cache
        .pieces
        .iter()
        .enumerate()
        .map(|(i, pieces)| pieces.len() + usize::from(cache.blank_after[i]))
        .sum()
}

pub(crate) fn entry_in_view(ui: &Ui, entry: &Entry) -> bool {
    match &ui.worker_view {
        None => true,
        Some(w) => match (entry.kind, entry.tag.as_deref(), entry.meta.worker.as_deref()) {
            (Kind::Assistant | Kind::Thinking, Some(tag), _) => tag == w,
            (Kind::Worker | Kind::Tool, _, Some(mw)) => mw == w,
            _ => false,
        },
    }
}

fn wrap_entries(ui: &Ui, width: usize, compact: bool, hashes: Vec<u64>) -> WrapCache {
    let width = width.max(12);

    let gutter = if compact { 3 } else { 14 };
    let body_w = width.saturating_sub(gutter + 1).max(8);
    let mut pieces = Vec::with_capacity(ui.entries.len());
    let mut blank_after = Vec::with_capacity(ui.entries.len());
    for entry in &ui.entries {
        if !entry_in_view(ui, entry) {
            pieces.push(Vec::new());
            blank_after.push(false);
            continue;
        }
        let entry_pieces = wrap_shown_entry(
            entry,
            ui.tools_expanded,
            body_w,
            compact,
            ui.thinking_expanded,
        );
        let blank = !matches!(entry.kind, Kind::Tool);
        pieces.push(entry_pieces);
        blank_after.push(blank);
    }
    let mut cache = WrapCache {
        width,
        compact,
        body_w,
        hashes,
        pieces,
        blank_after,
        total: 0,
    };
    cache.total = cache_total(&cache);
    cache
}

fn refresh_cache(
    cache: &mut WrapCache,
    entries: &[Entry],
    body_w: usize,
    compact: bool,
    hashes: &[u64],
    thinking_expanded: bool,
    tools_expanded: bool,
) -> Option<usize> {
    if cache.body_w != body_w || cache.compact != compact {
        return None;
    }
    if cache.hashes == hashes {
        return Some(cache.total);
    }
    let old_len = cache.hashes.len();

    if hashes.len() >= old_len && hashes[..old_len] == cache.hashes[..] {
        for entry in entries.iter().skip(old_len) {
            let pieces =
                wrap_shown_entry(entry, tools_expanded, body_w, compact, thinking_expanded);
            let blank = !matches!(entry.kind, Kind::Tool);
            cache.pieces.push(pieces);
            cache.blank_after.push(blank);
        }
        cache.hashes = hashes.to_vec();
        cache.total = cache_total(cache);
        return Some(cache.total);
    }

    if old_len == hashes.len()
        && old_len > 0
        && hashes[..hashes.len().saturating_sub(1)] == cache.hashes[1..]
    {
        cache.pieces.remove(0);
        cache.blank_after.remove(0);
        cache.hashes.remove(0);
        if let Some(entry) = entries.last() {
            let pieces =
                wrap_shown_entry(entry, tools_expanded, body_w, compact, thinking_expanded);
            let blank = !matches!(entry.kind, Kind::Tool);
            cache.pieces.push(pieces);
            cache.blank_after.push(blank);
        }
        cache.hashes = hashes.to_vec();
        cache.total = cache_total(cache);
        return Some(cache.total);
    }

    if old_len == hashes.len() {
        let changed: Vec<usize> = cache
            .hashes
            .iter()
            .zip(hashes)
            .enumerate()
            .filter(|(_, (old, new))| old != new)
            .map(|(idx, _)| idx)
            .collect();
        if changed.len() <= 8 {
            for idx in changed {
                let entry = &entries[idx];
                cache.pieces[idx] =
                    wrap_shown_entry(entry, tools_expanded, body_w, compact, thinking_expanded);
                cache.blank_after[idx] = !matches!(entry.kind, Kind::Tool);
            }
            cache.hashes = hashes.to_vec();
            cache.total = cache_total(cache);
            return Some(cache.total);
        }
    }
    None
}

pub(crate) fn transcript_total(ui: &mut Ui, width: usize, compact: bool) -> usize {
    let width = width.max(12);
    let gutter = if compact { 3 } else { 14 };
    let body_w = width.saturating_sub(gutter + 1).max(8);
    let hashes: Vec<u64> = ui.entries.iter().map(entry_fingerprint).collect();
    if let Some(cache) = ui.wrap_cache.as_mut() {
        if cache.width == width && cache.compact == compact {
            if let Some(total) = refresh_cache(
                cache,
                &ui.entries,
                body_w,
                compact,
                &hashes,
                ui.thinking_expanded,
                ui.tools_expanded,
            ) {
                return total;
            }
        }
    }
    let cache = wrap_entries(ui, width, compact, hashes);
    let total = cache.total;
    ui.wrap_cache = Some(cache);
    total
}

#[cfg(test)]
pub(crate) fn full_transcript_total(ui: &Ui, width: usize, compact: bool) -> usize {
    let width = width.max(12);
    let hashes = ui.entries.iter().map(entry_fingerprint).collect();
    wrap_entries(ui, width, compact, hashes).total
}

fn severity_style(level: Option<&str>) -> (Style, String) {
    let level = level.unwrap_or("info").to_ascii_uppercase();
    let color = match level.as_str() {
        "CRITICAL" | "HIGH" => RED,
        "MEDIUM" => AMBER,
        "LOW" => LINK,
        _ => MUTED,
    };
    (
        Style::default().fg(color).add_modifier(Modifier::BOLD),
        level,
    )
}

fn detail_short(detail: &str) -> Option<String> {
    let digits = detail
        .split("bound ")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .filter(|n| n.chars().all(|c| c.is_ascii_digit()));
    match digits {
        Some(n) => Some(format!("+{n} exchange(s)")),
        None => Some(detail.to_string()),
    }
}

pub(crate) fn event_spans(entry: &Entry) -> Vec<Span<'static>> {
    let dim = Style::default().fg(DIM);
    let muted = Style::default().fg(MUTED);
    let accent = Style::default().fg(ACCENT).add_modifier(Modifier::BOLD);
    let text = Style::default().fg(TEXT);
    let sep = || Span::styled(" · ", Style::default().fg(DIM));
    let mut out: Vec<Span<'static>> = Vec::new();
    match entry.kind {
        Kind::Tool => {
            if let Some(tool) = &entry.meta.tool {
                out.push(Span::styled(tool.clone(), accent));
                if entry.runs > 1 {
                    out.push(Span::styled(
                        format!(" ×{}", entry.runs),
                        Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
                    ));
                }
            } else if !entry.text.is_empty() {
                out.push(Span::styled(entry.text.clone(), text));
            }
            if let Some(target) = &entry.meta.target {
                out.push(sep());
                out.push(Span::styled(target.clone(), text));
            }
            if let Some(ms) = entry.meta.duration_ms {
                out.push(sep());
                out.push(Span::styled(duration(ms), muted));
            }
            if entry.status == Status::Failed && !entry.text.is_empty() {
                out.push(sep());
                out.push(Span::styled(entry.text.clone(), Style::default().fg(RED)));
            }
        }
        Kind::Finding => {
            let (severity_style, level) = severity_style(entry.meta.severity.as_deref());
            out.push(Span::styled(level, severity_style));
            if let Some(id) = entry.meta.id {
                out.push(sep());
                out.push(Span::styled(format!("#{id}"), dim));
            }
            if !entry.text.is_empty() {
                out.push(sep());
                out.push(Span::styled(
                    clip(&entry.text, 180),
                    Style::default().fg(TEXT),
                ));
            }
            if let Some(detail) = &entry.meta.detail {
                if let Some(short) = detail_short(detail) {
                    out.push(sep());
                    out.push(Span::styled(short, muted));
                }
            }
        }
        Kind::Worker => {
            if let Some(label) = entry
                .meta
                .worker_label
                .as_deref()
                .or(entry.meta.worker.as_deref())
            {
                out.push(Span::styled(label.to_string(), accent));
            }
            if let Some(id) = entry.meta.id {
                out.push(sep());
                out.push(Span::styled(format!("#{id}"), dim));
            }
            if entry.status == Status::Running {
                if !entry.text.is_empty() {
                    out.push(sep());
                    out.push(Span::styled(clip(&entry.text, 160), text));
                }
            } else if !entry.text.is_empty() {
                out.push(sep());
                out.push(Span::styled(entry.text.clone(), muted));
            }
            if let Some(detail) = &entry.meta.detail {
                out.push(sep());
                out.push(Span::styled(detail.clone(), muted));
            }
        }
        Kind::Intent | Kind::Fact | Kind::Goal | Kind::Proof | Kind::Retest => {
            if let Some(id) = entry.meta.id {
                let id_color = match entry.kind {
                    Kind::Proof => GREEN,
                    Kind::Retest => AMBER,
                    _ => ACCENT,
                };
                out.push(Span::styled(
                    format!("#{id}"),
                    Style::default().fg(id_color).add_modifier(Modifier::BOLD),
                ));
            }
            if !entry.text.is_empty() {
                out.push(sep());
                let color = match entry.kind {
                    Kind::Fact => MUTED,
                    Kind::Proof => GREEN,
                    Kind::Retest | Kind::Goal => AMBER,
                    _ => TEXT,
                };
                out.push(Span::styled(
                    clip(&entry.text, 180),
                    Style::default().fg(color),
                ));
            }
        }
        Kind::Plan => {
            out.push(Span::styled(entry.text.clone(), muted));
        }
        Kind::Steer => {
            out.push(Span::styled("❯ ", Style::default().fg(AMBER)));
            out.push(Span::styled(entry.text.clone(), Style::default().fg(AMBER)));
        }
        Kind::Thinking => {
            out.push(Span::styled(
                entry.text.clone(),
                Style::default().fg(MUTED).add_modifier(Modifier::ITALIC),
            ));
        }
        _ => {}
    }
    out
}

#[cfg(test)]
fn display_entry(entry: &Entry, expanded: bool) -> Entry {
    if expanded {
        if let Some(full) = &entry.full {
            let mut owned = entry.clone();
            owned.text = full.clone();
            return owned;
        }
    }
    entry.clone()
}

fn wrap_shown_entry(
    entry: &Entry,
    expanded: bool,
    body_w: usize,
    compact: bool,
    thinking_expanded: bool,
) -> Vec<StyledLine> {
    if expanded {
        if let Some(full) = &entry.full {
            let mut owned = entry.clone();
            owned.text = full.clone();
            return wrap_entry_text(&owned, body_w, compact, thinking_expanded);
        }
    }
    wrap_entry_text(entry, body_w, compact, thinking_expanded)
}

pub(crate) fn wrap_entry_text(
    entry: &Entry,
    body_w: usize,
    _compact: bool,
    thinking_expanded: bool,
) -> Vec<StyledLine> {
    if entry.kind == Kind::Thinking && !thinking_expanded {
        return vec![StyledLine {
            spans: vec![Span::styled(
                format!("thinking · {} chars", entry.text.len()),
                Style::default().fg(DIM).add_modifier(Modifier::ITALIC),
            )],
        }];
    }

    if entry.kind == Kind::Assistant {
        return markdown::render(&entry.text, body_w, markdown_theme());
    }
    let spans = event_spans(entry);
    if !spans.is_empty() {
        return markdown::wrap_spans(spans, body_w);
    }
    let mut pieces = Vec::new();
    if entry.text.is_empty() {
        pieces.push(StyledLine::default());
    } else {
        for raw in entry.text.lines() {
            for piece in wrap_line(raw, body_w) {
                pieces.push(StyledLine {
                    spans: vec![Span::raw(piece)],
                });
            }
        }
    }
    if pieces.is_empty() {
        pieces.push(StyledLine::default());
    }
    pieces
}

fn build_entry_line(
    ui: &Ui,
    entry: &Entry,
    body: &StyledLine,
    first: bool,
    body_w: usize,
    compact: bool,
) -> Line<'static> {
    let (idle_glyph, idle_color, idle_label) = entry.glyph();

    let label = match entry.kind {
        Kind::Assistant | Kind::Thinking => match entry.tag.as_deref() {
            Some(actor) => actor_label(actor),
            None => idle_label.to_string(),
        },
        _ => idle_label.to_string(),
    };
    let (glyph, color) = match entry.status {
        Status::Running => (spinner(ui.tick).to_string(), AMBER),
        Status::Done if entry.kind == Kind::Tool => ("✓".to_string(), GREEN),
        Status::Failed if entry.kind == Kind::Tool => ("!".to_string(), RED),
        Status::Done if entry.kind == Kind::Worker => ("└".to_string(), GREEN),
        Status::Failed if entry.kind == Kind::Worker => ("!".to_string(), RED),
        _ => (idle_glyph.to_string(), idle_color),
    };
    let text_color = match (entry.kind, entry.status) {
        (Kind::User, _) => Color::Rgb(238, 242, 248),
        (Kind::Assistant, _) => TEXT,
        (Kind::Thinking, _) => MUTED,
        (Kind::Tool, Status::Running) => Color::Rgb(238, 228, 200),
        (Kind::Tool, Status::Failed) | (Kind::Error, _) => Color::Rgb(240, 178, 178),
        (Kind::Tool, _) | (Kind::Success, _) => MUTED,
        (Kind::System, _) => MUTED,
        (Kind::Finding, _) => Color::Rgb(240, 178, 178),
        (Kind::Fact, _) => MUTED,
        (Kind::Intent, _) | (Kind::Goal, _) => TEXT,
        (Kind::Plan, _) | (Kind::Worker, _) => MUTED,
        (Kind::Proof, _) => GREEN,
        (Kind::Retest, _) | (Kind::Steer, _) => AMBER,
    };
    let bubble = entry.kind == Kind::User && !compact;
    let bg = if bubble { BUBBLE } else { PANEL_BG };

    let mut spans: Vec<Span<'static>> = Vec::with_capacity(body.spans.len() + 3);
    if compact {
        let prefix = if first {
            format!(" {glyph} ")
        } else {
            "   ".into()
        };
        spans.push(Span::styled(prefix, Style::default().fg(color).bg(bg)));
    } else if first {
        spans.push(Span::styled(
            format!(" {glyph} "),
            Style::default()
                .fg(color)
                .bg(bg)
                .add_modifier(Modifier::BOLD),
        ));
        spans.push(Span::styled(
            format!("{label:<10} "),
            Style::default()
                .fg(color)
                .bg(bg)
                .add_modifier(Modifier::BOLD),
        ));
    } else {
        spans.push(Span::styled(
            format!("   {:<11}", ""),
            Style::default().bg(bg),
        ));
    }

    for span in &body.spans {
        let mut style = span.style;
        if style.fg.is_none() {
            style = style.fg(text_color);
        }
        if style.bg.is_none() {
            style = style.bg(bg);
        }
        spans.push(Span::styled(span.content.clone(), style));
    }

    if bubble {
        let pad = body_w.saturating_sub(body.width());
        if pad > 0 {
            spans.push(Span::styled(" ".repeat(pad), Style::default().bg(bg)));
        }
    }
    Line::from(spans)
}

fn caret_glyph(tick: usize) -> &'static str {
    const FRAMES: [&str; 4] = ["▊", "▍", "▌", "▍"];
    FRAMES[(tick / 2) % FRAMES.len()]
}

fn streaming_chars(ui: &Ui) -> usize {
    ui.entries
        .last()
        .map(|e| e.text.chars().count())
        .unwrap_or(0)
}

fn append_caret(line: &mut Line<'static>, body_w: usize, tick: usize) {
    if line.width() + 2 > body_w {
        return;
    }
    line.spans.push(Span::styled(
        format!(" {}", caret_glyph(tick)),
        Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
    ));
}

fn transcript_window(
    ui: &mut Ui,
    width: usize,
    compact: bool,
    view: usize,
) -> (Vec<Line<'static>>, usize, usize) {
    let total = transcript_total(ui, width, compact);
    let max_scroll = total.saturating_sub(view);
    if ui.follow {
        ui.scroll = max_scroll;
    } else {
        ui.scroll = ui.scroll.min(max_scroll);
    }
    let start = ui.scroll;
    let end = (start + view).min(total);
    let last_idx = ui.entries.len().saturating_sub(1);
    let streaming = ui.streaming;
    let tick = ui.tick;
    let cache = ui.wrap_cache.as_ref().expect("cache was just ensured");
    let body_w = cache.body_w;
    let mut lines = Vec::with_capacity(end.saturating_sub(start));
    let mut offset = 0usize;
    for (idx, entry) in ui.entries.iter().enumerate() {
        let pieces = &cache.pieces[idx];
        let count = pieces.len() + usize::from(cache.blank_after[idx]);
        let entry_start = offset;
        let entry_end = offset + count;
        offset = entry_end;
        if entry_end <= start || entry_start >= end {
            continue;
        }
        let local_start = start.saturating_sub(entry_start);
        let local_end = (end - entry_start).min(count);
        for local in local_start..local_end {
            if local < pieces.len() {
                let first = local == 0;
                let last = local + 1 == pieces.len();
                let mut line = build_entry_line(ui, entry, &pieces[local], first, body_w, compact);
                if last
                    && idx == last_idx
                    && streaming
                    && ui.follow
                    && entry.kind == Kind::Assistant
                {
                    append_caret(&mut line, body_w, tick);
                }
                lines.push(line);
            } else {
                lines.push(Line::default());
            }
        }
    }
    (lines, total, ui.scroll)
}

#[cfg(test)]
pub(crate) fn transcript_lines(ui: &Ui, width: usize, compact: bool) -> Vec<Line<'static>> {
    let width = width.max(12);
    let gutter = if compact { 3 } else { 14 };
    let body_w = width.saturating_sub(gutter + 1).max(8);
    let mut lines: Vec<Line<'static>> = Vec::new();
    let last_idx = ui.entries.len().saturating_sub(1);
    for (idx, entry) in ui.entries.iter().enumerate() {
        let shown = display_entry(entry, ui.tools_expanded);
        let pieces = wrap_entry_text(&shown, body_w, compact, ui.thinking_expanded);
        let n = pieces.len();
        for (i, piece) in pieces.iter().enumerate() {
            let mut line = build_entry_line(ui, &shown, piece, i == 0, body_w, compact);
            if i + 1 == n
                && idx == last_idx
                && ui.streaming
                && ui.follow
                && entry.kind == Kind::Assistant
            {
                append_caret(&mut line, body_w, ui.tick);
            }
            lines.push(line);
        }
        if !matches!(entry.kind, Kind::Tool) {
            lines.push(Line::default());
        }
    }
    lines
}

fn draw_transcript(ui: &mut Ui, frame: &mut Frame, area: Rect, compact: bool) {
    if area.height == 0 || area.width == 0 {
        return;
    }
    let view = area.height as usize;
    let (lines, total, scroll) = transcript_window(ui, area.width as usize, compact, view);
    let max_scroll = total.saturating_sub(view);
    let show_bar = total > view && area.width > 2;
    let text_area = Rect {
        x: area.x,
        y: area.y,
        width: area.width.saturating_sub(u16::from(show_bar)),
        height: area.height,
    };

    ui.visible_rows = lines
        .iter()
        .map(|l| {
            let mut col = 0u16;
            let mut spans: Vec<(u16, String)> = Vec::new();
            for s in &l.spans {
                let w = UnicodeWidthStr::width(s.content.as_ref()) as u16;
                spans.push((col, s.content.to_string()));
                col += w;
            }
            spans
        })
        .collect();
    ui.last_transcript = area;
    let paragraph = Paragraph::new(lines)
        .style(Style::default().bg(PANEL_BG))
        .scroll((0, 0));
    frame.render_widget(paragraph, text_area);
    ui.scroll = scroll;

    if show_bar {
        let mut state = ScrollbarState::new(total)
            .position(ui.scroll)
            .viewport_content_length(view);
        let bar_area = Rect {
            x: area.x + area.width - 1,
            y: area.y,
            width: 1,
            height: area.height,
        };
        frame.render_stateful_widget(
            Scrollbar::new(ScrollbarOrientation::VerticalRight).style(Style::default().fg(DIM)),
            bar_area,
            &mut state,
        );
    }

    if !ui.follow && max_scroll > 0 {
        let indicator = format!(
            " ↑ {} lines · End to follow ",
            max_scroll.saturating_sub(ui.scroll)
        );
        let w = indicator.chars().count() as u16;
        if area.width > w + 4 {
            let rect = Rect {
                x: area.x + area.width - w - 1,
                y: area.y,
                width: w,
                height: 1,
            };
            frame.render_widget(Clear, rect);
            frame.render_widget(
                Paragraph::new(Span::styled(
                    indicator,
                    Style::default().fg(AMBER).bg(PANEL_BG),
                )),
                rect,
            );
        }
    }
}

pub(crate) fn actor_label(tag: &str) -> String {
    let base = tag.strip_prefix("worker-").unwrap_or(tag);
    let name = match base {
        "lantern" => "lantern",
        "sub-task" => "subtask",
        other => other,
    };
    if tag.starts_with("worker-") {
        format!("worker-{name}")
    } else {
        name.to_string()
    }
    .to_uppercase()
}

pub(crate) fn team_rows(ui: &Ui) -> Vec<(String, String, ratatui::style::Color, String)> {
    let mut seen: Vec<(String, String, ratatui::style::Color, String)> = Vec::new();
    for e in ui.entries.iter().rev() {
        let (actor, raw) = match (e.kind, e.tag.as_deref(), e.meta.worker.as_deref()) {
            (Kind::Assistant | Kind::Thinking, Some(tag), _) => {
                (actor_label(tag), tag.to_string())
            }
            (Kind::Worker | Kind::Tool, _, Some(w)) => {
                let label = e
                    .meta
                    .worker_label
                    .clone()
                    .unwrap_or_else(|| "worker".to_string());
                (label, w.to_string())
            }
            _ => continue,
        };
        if seen.iter().any(|(a, _, _, _)| *a == actor) {
            continue;
        }
        let (state, color) = match e.status {
            Status::Running => ("··· live".to_string(), AMBER),
            Status::Failed => ("! failed".to_string(), RED),
            Status::Done => ("✓ done".to_string(), GREEN),
            Status::Idle => ("· idle".to_string(), MUTED),
        };
        seen.push((actor, state, color, raw));
        if seen.len() == 6 {
            break;
        }
    }
    seen
}

fn draw_sidebar(ui: &mut Ui, frame: &mut Frame, area: Rect) {
    let block = panel("operation");
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.height < 4 {
        return;
    }
    let width = inner.width.saturating_sub(1) as usize;
    let mut lines: Vec<Line<'static>> = Vec::new();

    let section = |lines: &mut Vec<Line<'static>>, title: &str| {
        lines.push(Line::from(vec![
            Span::styled(" ▸ ", Style::default().fg(DIM)),
            Span::styled(
                title.to_string(),
                Style::default().fg(DIM).add_modifier(Modifier::BOLD),
            ),
        ]));
    };

    section(&mut lines, "TARGET");
    let target = ui
        .session
        .target
        .clone()
        .unwrap_or_else(|| "not set".into());
    for l in wrap_line(&target, width).into_iter().take(3) {
        lines.push(Line::from(Span::styled(
            l,
            Style::default()
                .fg(if ui.session.target.is_some() {
                    ACCENT
                } else {
                    MUTED
                })
                .add_modifier(Modifier::BOLD),
        )));
    }
    section(&mut lines, "SCOPE");
    let scope = ui.session.scope.clone().unwrap_or_else(|| "not set".into());
    for l in wrap_line(&scope, width).into_iter().take(3) {
        lines.push(Line::from(Span::styled(
            l,
            Style::default().fg(if ui.session.scope.is_some() {
                Color::Rgb(220, 228, 238)
            } else {
                MUTED
            }),
        )));
    }

    if let Some(run) = &ui.run {
        let secs = run.started.elapsed().as_secs();
        section(&mut lines, "RUNNING");
        lines.push(Line::from(vec![
            Span::styled(
                format!(" {} ", spinner(ui.tick)),
                Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!(" {} ", clip(&run.role, width.saturating_sub(12))),
                Style::default()
                    .fg(AMBER)
                    .bg(KEY_BG)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("{:02}:{:02}", secs / 60, secs % 60),
                Style::default().fg(AMBER),
            ),
        ]));
        for l in wrap_line(&run.last_action, width).into_iter().take(2) {
            lines.push(Line::from(Span::styled(
                l,
                Style::default().fg(Color::Rgb(224, 232, 240)),
            )));
        }
        lines.push(Line::from(Span::styled(
            format!(
                " {} steps · {} tools · {:.1}k tok",
                run.steps,
                run.tools,
                (run.tokens_in + run.tokens_out) as f64 / 1000.0
            ),
            Style::default().fg(MUTED),
        )));
    }

    section(&mut lines, "TEAM");
    let team = team_rows(ui);
    if team.is_empty() {
        lines.push(Line::from(Span::styled(
            " no agents yet",
            Style::default().fg(MUTED),
        )));
    }
    let sidebar_top = inner.y + lines.len() as u16 + 1;
    ui.last_sidebar_rows.clear();
    for (actor, state, color, raw) in team {
        let row_y = sidebar_top + ui.last_sidebar_rows.len() as u16;
        let active = ui.worker_view.as_deref() == Some(raw.as_str());
        let (marker, name_style) = if active {
            ("▸", Style::default().fg(ACCENT).add_modifier(Modifier::BOLD))
        } else {
            (" ", Style::default().fg(TEXT))
        };
        lines.push(Line::from(vec![
            Span::styled(format!("{marker}{actor:<10}"), name_style),
            Span::styled(format!(" {state}"), Style::default().fg(color)),
        ]));
        ui.last_sidebar_rows
            .push((Rect::new(inner.x, row_y, inner.width, 1), raw));
    }

    section(&mut lines, "ACTIVITY");
    if ui.trail.is_empty() {
        lines.push(Line::from(Span::styled(
            " waiting for an instruction",
            Style::default().fg(MUTED),
        )));
    }
    let recent: Vec<&String> = ui.trail.iter().rev().take(9).rev().collect();
    let last = recent.len().saturating_sub(1);
    for (i, t) in recent.iter().enumerate() {
        let color = if i == last { AMBER } else { MUTED };
        lines.push(Line::from(Span::styled(
            format!(" {}", clip(t, width.saturating_sub(1))),
            Style::default().fg(color),
        )));
    }

    if let Some(u) = &ui.usage {
        section(&mut lines, "LAST RUN");
        lines.push(Line::from(vec![
            Span::styled(
                format!(" {} finding(s) ", u.findings),
                Style::default()
                    .fg(Color::Black)
                    .bg(if u.findings > 0 { RED } else { GREEN })
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!(" {} steps · {} tools", u.steps, u.tools),
                Style::default().fg(MUTED),
            ),
        ]));
        lines.push(Line::from(Span::styled(
            format!(
                " {:.1}s · {} in / {} out · ctx {}",
                u.elapsed_ms as f64 / 1000.0,
                u.input,
                u.output,
                u.peak_context
            ),
            Style::default().fg(MUTED),
        )));
        if let Some(path) = &u.report {
            let name = std::path::Path::new(path)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| path.clone());
            lines.push(Line::from(Span::styled(
                format!(" ⤷ {}", clip(&name, width.saturating_sub(3))),
                Style::default().fg(DIM),
            )));
        }
    }

    section(&mut lines, "BUDGET");
    for l in wrap_line(&ui.startup, width).into_iter().take(2) {
        lines.push(Line::from(Span::styled(l, Style::default().fg(DIM))));
    }

    section(&mut lines, "KEYS");
    for (key, action) in [
        ("Enter", "send / steer"),
        ("Esc", "abort / clear"),
        ("PgUp", "scroll"),
        ("End", "follow"),
        ("/", "commands"),
        ("?", "help"),
    ] {
        lines.push(hints(&[(key, action)]));
    }

    let paragraph = Paragraph::new(lines).wrap(Wrap { trim: false });
    let padded = Rect {
        x: inner.x + 1,
        y: inner.y,
        width: inner.width.saturating_sub(1),
        height: inner.height,
    };
    frame.render_widget(paragraph, padded);
}

fn pulse_bar(tick: usize, width: usize) -> Vec<Span<'static>> {
    let width = width.max(6);
    let pos = (tick / 2) % (width + 5);
    let start = pos.saturating_sub(3).min(width);
    let end = pos.min(width);
    let mut spans = Vec::new();
    let rail = Style::default().fg(Color::Rgb(48, 60, 74));
    if start > 0 {
        spans.push(Span::styled("─".repeat(start), rail));
    }
    if end > start {
        spans.push(Span::styled(
            "━".repeat(end - start),
            Style::default().fg(ACCENT),
        ));
    }
    if end < width {
        spans.push(Span::styled("─".repeat(width - end), rail));
    }
    spans
}

fn draw_activity(ui: &Ui, frame: &mut Frame, area: Rect, compact: bool) {
    if let Some(search) = &ui.search {
        let total = search.matches.len();
        let pos = if total == 0 {
            "0/0".to_string()
        } else {
            format!("{}/{}", search.cur + 1, total)
        };
        let line = Line::from(vec![
            Span::styled(
                " search: ",
                Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
            ),
            Span::styled(format!("{}▊  ", search.query), Style::default().fg(TEXT)),
            Span::styled(
                format!("{pos} · enter next · esc close"),
                Style::default().fg(DIM),
            ),
        ]);
        frame.render_widget(
            Paragraph::new(line).style(Style::default().bg(PANEL_BG)),
            area,
        );
        return;
    }
    let (left, right) = if let Some(run) = &ui.run {
        let secs = run.started.elapsed().as_secs();
        let mut spans = Vec::new();
        if !compact {
            spans.extend(pulse_bar(ui.tick, 9));
            spans.push(Span::raw(" "));
        }
        spans.push(Span::styled(
            format!(" {} ", spinner(ui.tick)),
            Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
        ));
        spans.push(Span::styled(
            format!(" {} ", clip(&run.role, 14)),
            Style::default()
                .fg(AMBER)
                .bg(KEY_BG)
                .add_modifier(Modifier::BOLD),
        ));
        spans.push(Span::styled(
            format!(" {}", clip(&run.last_action, if compact { 24 } else { 42 })),
            Style::default().fg(Color::Rgb(228, 234, 242)),
        ));
        if !compact {
            spans.push(Span::styled(
                format!(
                    "   {} steps · {} tools · {:.1}k tok",
                    run.steps,
                    run.tools,
                    (run.tokens_in + run.tokens_out) as f64 / 1000.0
                ),
                Style::default().fg(MUTED),
            ));
            let (steering, follow_up) = ui.queue_counts();
            if steering > 0 || follow_up > 0 {
                spans.push(Span::styled(
                    format!(" · steer {steering} · follow-up {follow_up} (alt+↑ dequeue)"),
                    Style::default().fg(AMBER),
                ));
            }
        }
        let mut right_spans = Vec::new();
        if !compact {
            right_spans.push(Span::styled("elapsed ", Style::default().fg(MUTED)));
        }
        right_spans.push(Span::styled(
            format!("{:02}:{:02}  ", secs / 60, secs % 60),
            Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
        ));
        right_spans.push(Span::styled(
            if compact { "Esc" } else { "Esc abort" },
            Style::default().fg(DIM),
        ));
        let right = Line::from(right_spans).alignment(Alignment::Right);
        (Line::from(spans), right)
    } else {
        let left = Line::from(vec![
            Span::styled(" ● ", Style::default().fg(GREEN)),
            Span::styled(
                if compact {
                    "ready"
                } else {
                    "ready · type an instruction; target and scope are inferred"
                },
                Style::default().fg(MUTED),
            ),
        ]);
        let right = Line::from(vec![
            Span::styled(
                if compact { " / " } else { " / commands " },
                Style::default().fg(DIM),
            ),
            Span::styled(
                if compact { " ? " } else { " ? keys " },
                Style::default().fg(DIM),
            ),
        ])
        .alignment(Alignment::Right);
        (left, right)
    };
    let right_w = right.width().min(area.width as usize / 2) as u16;
    let left_w = area.width.saturating_sub(right_w);
    frame.render_widget(
        Paragraph::new(left).style(Style::default().bg(PANEL_BG)),
        Rect {
            x: area.x,
            y: area.y,
            width: left_w,
            height: 1,
        },
    );
    frame.render_widget(
        Paragraph::new(right).style(Style::default().bg(PANEL_BG)),
        Rect {
            x: area.x + left_w,
            y: area.y,
            width: right_w,
            height: 1,
        },
    );
}

const MAX_COMPOSER_LINES: usize = 8;

pub(crate) fn composer_wrap(text: &str, width: usize) -> Vec<(usize, usize)> {
    let width = width.max(1);
    if text.is_empty() {
        return vec![(0, 0)];
    }
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut col = 0usize;
    for (i, ch) in text.char_indices() {
        if ch == '\n' {
            out.push((start, i));
            start = i + 1;
            col = 0;
            continue;
        }
        let cw = unicode_width::UnicodeWidthChar::width(ch).unwrap_or(1);
        if col + cw > width && i > start {
            out.push((start, i));
            start = i;
            col = 0;
        }
        col += cw;
    }
    out.push((start, text.len()));
    out
}

pub(crate) fn composer_height(ui: &Ui, width: u16, avail_h: u16) -> u16 {
    if avail_h < 17 {
        return 3;
    }
    let text_w = width.saturating_sub(4).max(8) as usize;
    let lines = composer_wrap(&ui.composer.text, text_w)
        .len()
        .clamp(1, MAX_COMPOSER_LINES);
    (lines as u16 + 3).min(11)
}

pub(crate) fn draw_composer(
    ui: &mut Ui,
    frame: &mut Frame,
    area: Rect,
    compact: bool,
) -> Option<(u16, u16)> {
    let hint_h = u16::from(area.height >= 4);
    let block_h = area.height.saturating_sub(hint_h).max(3);
    let parts = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(block_h), Constraint::Length(hint_h)])
        .split(area);

    let border = if ui.run.is_some() {
        AMBER
    } else if ui.composer.text.is_empty() {
        DIM
    } else {
        ACCENT
    };
    let text_w = parts[0].width.saturating_sub(4).max(1) as usize;
    let ranges = composer_wrap(&ui.composer.text, text_w);

    let inner = panel("").inner(parts[0]);
    if inner.height == 0 || inner.width < 3 {
        return None;
    }

    let cursor =
        floor_char_boundary(&ui.composer.text, ui.composer.cursor).min(ui.composer.text.len());
    let cursor_line = ranges
        .iter()
        .position(|(start, end)| cursor >= *start && cursor <= *end)
        .unwrap_or(ranges.len().saturating_sub(1));
    let max_lines = inner.height as usize;
    let follow_start = if ranges.len() > max_lines {
        cursor_line
            .saturating_sub(max_lines.saturating_sub(1))
            .min(ranges.len() - max_lines)
    } else {
        0
    };

    let max_scroll = follow_start;
    let scroll = ui.composer.scroll.min(max_scroll);
    let start_line = follow_start.saturating_sub(scroll);
    ui.composer_layout = ComposerLayout {
        inner,
        text_w,
        ranges: ranges.clone(),
        start_line,
    };

    let title = if ranges.len() > 1 {
        if scroll > 0 {
            format!("prompt · {} lines · {}↑", ranges.len(), scroll)
        } else {
            format!("prompt · {} lines", ranges.len())
        }
    } else {
        "prompt".to_string()
    };
    let block = panel(&title).border_style(Style::default().fg(border));
    frame.render_widget(block, parts[0]);

    let mut lines: Vec<Line<'static>> = Vec::new();
    if ui.composer.text.is_empty() {
        lines.push(Line::from(vec![
            Span::styled(
                "❯ ",
                Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                if compact {
                    "ask lantern anything…"
                } else {
                    "Ask lantern anything — e.g. \"assess example.com\"  ·  / commands · ? keys"
                },
                Style::default().fg(DIM),
            ),
        ]));
    } else {
        let selection = ui.composer.selection_range();
        for (idx, (start, end)) in ranges.iter().enumerate().skip(start_line).take(max_lines) {
            let prefix = if idx == 0 { "❯ " } else { "  " };
            let mut spans = vec![Span::styled(
                prefix,
                Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
            )];
            spans.extend(composer_selection_spans(
                &ui.composer.text,
                *start,
                *end,
                selection,
            ));
            lines.push(Line::from(spans));
        }
    }
    frame.render_widget(
        Paragraph::new(lines).style(Style::default().bg(PANEL_BG)),
        inner,
    );

    let keys: &[(&str, &str)] = if compact {
        if ui.composer.text.starts_with('/') {
            &[("Enter", "run"), ("⇧Enter", "newline")]
        } else if ui.run.is_some() {
            &[("Enter", "steer"), ("Esc", "abort")]
        } else {
            &[("Enter", "send"), ("⇧Enter", "newline")]
        }
    } else if ui.composer.text.starts_with('/') {
        &[
            ("↑↓", "choose"),
            ("Tab", "complete"),
            ("Enter", "run"),
            ("⇧Enter", "newline"),
        ]
    } else if ui.run.is_some() {
        &[
            ("Enter", "steer"),
            ("⇧Enter", "newline"),
            ("Esc", "abort"),
            ("PgUp", "scroll"),
        ]
    } else {
        &[
            ("Enter", "send"),
            ("⇧Enter", "newline"),
            ("/", "commands"),
            ("?", "help"),
        ]
    };
    if parts[1].height > 0 {
        let row = Rect {
            x: parts[1].x + 1,
            y: parts[1].y,
            width: parts[1].width.saturating_sub(2),
            height: 1,
        };
        let hint_line = hints(keys);
        let hints_w = hint_line.width() as u16;
        frame.render_widget(
            Paragraph::new(hint_line).style(Style::default().bg(PANEL_BG)),
            row,
        );
        if !ui.composer.text.is_empty() {
            let count = format!("{} chars ", ui.composer.text.chars().count());
            let w = count.chars().count() as u16;
            if row.width > hints_w.saturating_add(w).saturating_add(2) {
                frame.render_widget(
                    Paragraph::new(Span::styled(count, Style::default().fg(DIM)))
                        .alignment(Alignment::Right),
                    Rect {
                        x: row.x + row.width - w,
                        y: row.y,
                        width: w,
                        height: 1,
                    },
                );
            }
        }
    }

    if cursor_line < start_line || cursor_line >= start_line.saturating_add(max_lines) {
        return None;
    }
    let visible_line = cursor_line - start_line;
    let line_start = ranges[cursor_line].0;
    let col = 2 + unicode_width::UnicodeWidthStr::width(&ui.composer.text[line_start..cursor]);
    Some((
        inner.x + (col as u16).min(inner.width.saturating_sub(1)),
        inner.y + visible_line as u16,
    ))
}

fn composer_selection_spans(
    text: &str,
    start: usize,
    end: usize,
    selection: Option<(usize, usize)>,
) -> Vec<Span<'static>> {
    let normal = Style::default().fg(Color::Rgb(235, 238, 244));
    let selected = Style::default().fg(Color::Rgb(10, 14, 20)).bg(ACCENT);
    let mut out = Vec::new();
    let Some((sel_start, sel_end)) = selection else {
        out.push(Span::styled(text[start..end].to_string(), normal));
        return out;
    };
    let a = sel_start.max(start);
    let b = sel_end.min(end);
    if a >= b {
        out.push(Span::styled(text[start..end].to_string(), normal));
        return out;
    }
    if start < a {
        out.push(Span::styled(text[start..a].to_string(), normal));
    }
    out.push(Span::styled(text[a..b].to_string(), selected));
    if b < end {
        out.push(Span::styled(text[b..end].to_string(), normal));
    }
    out
}
