//! A small, allocation-conscious markdown renderer for the chat transcript.
//!
//! The model streams markdown. Rendering the raw source in a terminal makes
//! headings, emphasis, lists and fenced code read as punctuation soup. This
//! module turns the subset an assessment agent actually emits into
//! `ratatui` spans: headings, bullet and ordered lists, task lists, quotes,
//! rules, fenced/indented code, links, bold, italic, strikethrough and inline
//! code. It is deliberately not a full CommonMark implementation: it never
//! panics on malformed input, never emits a line wider than the column it was
//! given, and treats every byte as data.
//!
//! The renderer is called only when a transcript entry changes (the caller
//! caches the result by width and content fingerprint), so it adds no work to
//! the steady-state 50 ms redraw.

use ratatui::style::{Color, Modifier, Style};
use ratatui::text::Span;
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

/// Colours for one transcript theme. Kept explicit so the caller owns the
/// palette and this module stays testable without a terminal.
#[derive(Debug, Clone, Copy)]
pub struct Theme {
    pub text: Color,
    pub heading: Color,
    pub accent: Color,
    pub code: Color,
    pub code_bg: Color,
    pub muted: Color,
    pub link: Color,
}

/// One rendered body line. The transcript adds the role gutter and the panel
/// background after wrapping, so this type is just styled spans.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StyledLine {
    pub spans: Vec<Span<'static>>,
}

impl StyledLine {
    pub fn width(&self) -> usize {
        self.spans
            .iter()
            .map(|span| UnicodeWidthStr::width(span.content.as_ref()))
            .sum()
    }

    fn span(text: impl Into<String>, style: Style) -> Self {
        Self {
            spans: vec![Span::styled(text.into(), style)],
        }
    }
}

fn char_width(c: char) -> usize {
    UnicodeWidthChar::width(c).unwrap_or(1)
}

fn text_width(text: &str) -> usize {
    UnicodeWidthStr::width(text)
}

fn base(theme: Theme) -> Style {
    Style::default().fg(theme.text)
}

/// Render `source` to body lines at most `width` columns wide.
pub fn render(source: &str, width: usize, theme: Theme) -> Vec<StyledLine> {
    let width = width.max(8);
    let mut out = Vec::new();
    let mut fence: Option<&str> = None;
    for raw in source.split('\n') {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        let trimmed = line.trim_start();
        let fence_marker = fence_marker(trimmed);
        if let Some(marker) = fence_marker {
            match fence {
                None => fence = Some(marker),
                Some(open) if marker == open => fence = None,
                // A different marker inside a fence is code, not a new block.
                Some(_) => out.extend(code_lines(line, width, theme)),
            }
            continue;
        }
        if fence.is_some() {
            out.extend(code_lines(line, width, theme));
            continue;
        }
        if line.trim().is_empty() {
            out.push(StyledLine::default());
            continue;
        }

        // Deeply indented input must not push the body off the column. The
        // gutter is cosmetic; the content is what matters.
        let indent = (line.len() - trimmed.len())
            .min(8)
            .min(width.saturating_sub(4));
        if let Some((level, content)) = heading(trimmed) {
            let style = Style::default()
                .fg(theme.heading)
                .add_modifier(Modifier::BOLD);
            let prefix = if level == 1 {
                vec![Span::styled("▍ ", style)]
            } else {
                vec![Span::styled("  ", Style::default())]
            };
            let cont = vec![Span::styled("  ", Style::default())];
            let spans = inline(content, style, theme);
            out.extend(wrap(spans, width, prefix, cont));
            continue;
        }

        if is_rule(trimmed) {
            let n = width.clamp(8, 48);
            out.push(StyledLine::span(
                "─".repeat(n),
                Style::default().fg(theme.muted),
            ));
            continue;
        }

        // Markdown table separator rows are structural noise in a transcript.
        if trimmed.starts_with('|') && is_table_separator(trimmed) {
            continue;
        }

        if let Some(content) = trimmed.strip_prefix('>').map(str::trim_start) {
            let style = Style::default()
                .fg(theme.muted)
                .add_modifier(Modifier::ITALIC);
            let prefix = vec![Span::styled("▏ ", Style::default().fg(theme.accent))];
            let cont = vec![Span::styled("  ", Style::default())];
            let spans = inline(content, style, theme);
            out.extend(wrap(spans, width, prefix, cont));
            continue;
        }

        if let Some((marker, content)) = bullet(trimmed) {
            let (marker, marker_style) = match marker {
                Bullet::Task(false) => ("☐ ", Style::default().fg(theme.muted)),
                Bullet::Task(true) => ("☑ ", Style::default().fg(theme.accent)),
                Bullet::Plain => ("• ", Style::default().fg(theme.accent)),
            };
            let prefix_text = format!("{}{}", " ".repeat(indent), marker);
            let prefix = vec![Span::styled(prefix_text.clone(), marker_style)];
            let cont = vec![Span::styled(
                " ".repeat(indent + text_width(marker)),
                Style::default(),
            )];
            let spans = inline(content, base(theme), theme);
            out.extend(wrap(spans, width, prefix, cont));
            continue;
        }

        if let Some((number, content)) = ordered(trimmed) {
            let prefix_text = format!("{}{}. ", " ".repeat(indent), number);
            let prefix = vec![Span::styled(
                prefix_text.clone(),
                Style::default()
                    .fg(theme.accent)
                    .add_modifier(Modifier::BOLD),
            )];
            let cont = vec![Span::styled(
                " ".repeat(text_width(&prefix_text)),
                Style::default(),
            )];
            let spans = inline(content, base(theme), theme);
            out.extend(wrap(spans, width, prefix, cont));
            continue;
        }

        // Four leading spaces outside a fence is an indented code block.
        if indent >= 4 {
            out.extend(code_lines(trimmed, width, theme));
            continue;
        }

        let spans = inline(trimmed, base(theme), theme);
        out.extend(wrap(spans, width, Vec::new(), Vec::new()));
    }
    if out.is_empty() {
        out.push(StyledLine::default());
    }
    out
}

fn fence_marker(trimmed: &str) -> Option<&'static str> {
    if trimmed.starts_with("```") {
        Some("```")
    } else if trimmed.starts_with("~~~") {
        Some("~~~")
    } else {
        None
    }
}

fn heading(trimmed: &str) -> Option<(usize, &str)> {
    let level = trimmed.chars().take_while(|c| *c == '#').count();
    if !(1..=6).contains(&level) {
        return None;
    }
    let rest = &trimmed[level..];
    rest.strip_prefix(' ')
        .map(|content| (level, content.trim_end()))
}

fn is_rule(trimmed: &str) -> bool {
    // Allocation-free scan: `render` calls this for every non-code line, so
    // collecting a compacted copy per line was pure churn.
    let mut rule: Option<char> = None;
    let mut count = 0usize;
    for c in trimmed.chars() {
        if c.is_whitespace() {
            continue;
        }
        match rule {
            None => rule = Some(c),
            Some(r) if r == c => {}
            Some(_) => return false,
        }
        count += 1;
    }
    count >= 3 && matches!(rule, Some('-' | '*' | '_'))
}

fn is_table_separator(trimmed: &str) -> bool {
    let inner = trimmed.trim_matches('|');
    !inner.is_empty()
        && inner.chars().all(|c| matches!(c, '-' | ':' | '|' | ' '))
        && inner.contains('-')
}

enum Bullet {
    Plain,
    Task(bool),
}

fn bullet(trimmed: &str) -> Option<(Bullet, &str)> {
    let mut chars = trimmed.chars();
    let first = chars.next()?;
    if !matches!(first, '-' | '*' | '+') {
        return None;
    }
    let rest = &trimmed[first.len_utf8()..];
    let content = rest.strip_prefix(' ')?;
    let content = content.trim_start();
    if let Some(rest) = content
        .strip_prefix("[ ]")
        .or_else(|| content.strip_prefix("[x]"))
        .or_else(|| content.strip_prefix("[X]"))
    {
        let done = !content.starts_with("[ ]");
        if rest.is_empty() || rest.starts_with(' ') {
            return Some((Bullet::Task(done), rest.trim_start()));
        }
    }
    Some((Bullet::Plain, content))
}

fn ordered(trimmed: &str) -> Option<(String, &str)> {
    let digits = trimmed.chars().take_while(|c| c.is_ascii_digit()).count();
    if digits == 0 || digits > 9 {
        return None;
    }
    let rest = &trimmed[digits..];
    let content = rest.strip_prefix(". ")?.trim_start();
    Some((trimmed[..digits].to_string(), content))
}

fn code_lines(raw: &str, width: usize, theme: Theme) -> Vec<StyledLine> {
    let style = Style::default().fg(theme.code).bg(theme.code_bg);
    let indent = "  ";
    let available = width.saturating_sub(text_width(indent)).max(4);
    let mut out = Vec::new();
    for chunk in wrap_chars(raw, available) {
        let mut spans = vec![Span::styled(indent.to_string(), style)];
        let w = text_width(&chunk);
        if !chunk.is_empty() {
            spans.push(Span::styled(chunk, style));
        }
        let pad = width.saturating_sub(text_width(indent) + w);
        if pad > 0 {
            spans.push(Span::styled(" ".repeat(pad), style));
        }
        out.push(StyledLine { spans });
    }
    if out.is_empty() {
        out.push(StyledLine::span(indent, style));
    }
    out
}

/// Wrap by display width without splitting a UTF-8 character.
fn wrap_chars(text: &str, width: usize) -> Vec<String> {
    let width = width.max(1);
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut cur_w = 0usize;
    for ch in text.chars() {
        let cw = char_width(ch);
        if cur_w + cw > width && !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
            cur_w = 0;
        }
        cur.push(ch);
        cur_w += cw;
    }
    if !cur.is_empty() || out.is_empty() {
        out.push(cur);
    }
    out
}

#[derive(Clone)]
struct Word {
    spans: Vec<Span<'static>>,
    width: usize,
}

fn split_words(spans: &[Span<'_>]) -> Vec<Word> {
    let mut words: Vec<Word> = Vec::new();
    let mut current: Option<Word> = None;
    for span in spans {
        for (idx, part) in span.content.split(' ').enumerate() {
            if idx > 0 {
                if let Some(word) = current.take() {
                    words.push(word);
                }
            }
            if part.is_empty() {
                continue;
            }
            let word = current.get_or_insert_with(|| Word {
                spans: Vec::new(),
                width: 0,
            });
            word.spans.push(Span::styled(part.to_string(), span.style));
            word.width += text_width(part);
        }
    }
    if let Some(word) = current {
        words.push(word);
    }
    words
}

/// Keep a prefix inside the column even if the source had an absurd indent.
fn clip_prefix(spans: Vec<Span<'static>>, width: usize) -> (Vec<Span<'static>>, usize) {
    let mut out = Vec::with_capacity(spans.len());
    let mut used = 0usize;
    for span in spans {
        if used >= width {
            break;
        }
        let mut text = String::new();
        for ch in span.content.chars() {
            let cw = char_width(ch);
            if used + cw > width {
                break;
            }
            text.push(ch);
            used += cw;
        }
        if !text.is_empty() {
            out.push(Span::styled(text, span.style));
        }
    }
    (out, used)
}

fn wrap(
    spans: Vec<Span<'static>>,
    width: usize,
    first_prefix: Vec<Span<'static>>,
    cont_prefix: Vec<Span<'static>>,
) -> Vec<StyledLine> {
    let words = split_words(&spans);
    let (first_prefix, first_w) = clip_prefix(first_prefix, width.saturating_sub(2));
    let (cont_prefix, cont_w) = clip_prefix(cont_prefix, width.saturating_sub(2));
    if words.is_empty() {
        return vec![StyledLine {
            spans: first_prefix,
        }];
    }

    let mut lines = Vec::new();
    let mut cur = first_prefix;
    let mut cur_w = first_w;
    let mut prefix_w = first_w;
    let mut pending_space = false;

    for word in words {
        let space_w = usize::from(pending_space);
        if cur_w + space_w + word.width <= width {
            if pending_space {
                cur.push(Span::raw(" "));
                cur_w += 1;
            }
            cur.extend(word.spans);
            cur_w += word.width;
            pending_space = true;
            continue;
        }
        // The word does not fit on this line. Start a continuation line unless
        // this is already an empty one.
        if cur_w > prefix_w {
            lines.push(StyledLine { spans: cur });
            cur = cont_prefix.clone();
            cur_w = cont_w;
            prefix_w = cont_w;
            pending_space = false;
        }
        let space_w = usize::from(pending_space);
        if cur_w + space_w + word.width <= width {
            if pending_space {
                cur.push(Span::raw(" "));
                cur_w += 1;
            }
            cur.extend(word.spans);
            cur_w += word.width;
            pending_space = true;
            continue;
        }
        if pending_space && cur_w < width {
            cur.push(Span::raw(" "));
            cur_w += 1;
        }
        // A single token wider than the column: split it by character.
        for span in word.spans {
            for ch in span.content.chars() {
                let cw = char_width(ch);
                if cur_w + cw > width && cur_w > prefix_w {
                    lines.push(StyledLine { spans: cur });
                    cur = cont_prefix.clone();
                    cur_w = cont_w;
                    prefix_w = cont_w;
                }
                cur.push(Span::styled(ch.to_string(), span.style));
                cur_w += cw;
            }
        }
        pending_space = true;
    }
    lines.push(StyledLine { spans: cur });
    lines
}

/// Wrap already-styled spans to `width`. Event rows use this so a tool name,
/// target, severity and duration keep their own colours while the paragraph
/// logic handles continuation lines.
pub fn wrap_spans(spans: Vec<Span<'static>>, width: usize) -> Vec<StyledLine> {
    if spans.is_empty() {
        return vec![StyledLine::default()];
    }
    wrap(spans, width.max(8), Vec::new(), Vec::new())
}

fn inline(text: &str, base: Style, theme: Theme) -> Vec<Span<'static>> {
    let mut out = Vec::new();
    let mut buf = String::new();
    let mut i = 0usize;
    while i < text.len() {
        let rest = &text[i..];
        if let Some(next) = rest.strip_prefix('\\') {
            if let Some(ch) = next.chars().next() {
                buf.push(ch);
                i += 1 + ch.len_utf8();
                continue;
            }
        }
        if rest.starts_with("**") || rest.starts_with("__") {
            let marker = &rest[..2];
            if let Some(end) = rest[2..].find(marker) {
                if end > 0 {
                    push_buf(&mut out, &mut buf, base);
                    let inner = &rest[2..2 + end];
                    out.push(Span::styled(
                        inner.to_string(),
                        base.patch(Style::default().add_modifier(Modifier::BOLD)),
                    ));
                    i += 2 + end + 2;
                    continue;
                }
            }
        }
        if let Some(struck) = rest.strip_prefix("~~") {
            if let Some(end) = struck.find("~~") {
                if end > 0 {
                    push_buf(&mut out, &mut buf, base);
                    let inner = &struck[..end];
                    out.push(Span::styled(
                        inner.to_string(),
                        base.patch(Style::default().add_modifier(Modifier::CROSSED_OUT)),
                    ));
                    i += 2 + end + 2;
                    continue;
                }
            }
        }
        if let Some(code) = rest.strip_prefix('`') {
            if let Some(end) = code.find('`') {
                if end > 0 {
                    push_buf(&mut out, &mut buf, base);
                    out.push(Span::styled(
                        code[..end].to_string(),
                        Style::default().fg(theme.code).bg(theme.code_bg),
                    ));
                    i += 1 + end + 1;
                    continue;
                }
            }
        }
        if rest.starts_with('[') {
            if let Some((label, url, consumed)) = link(rest) {
                push_buf(&mut out, &mut buf, base);
                out.push(Span::styled(
                    label.to_string(),
                    Style::default()
                        .fg(theme.link)
                        .add_modifier(Modifier::UNDERLINED),
                ));
                if !url.is_empty() && url != label {
                    out.push(Span::styled(
                        format!(" ({url})"),
                        Style::default().fg(theme.muted),
                    ));
                }
                i += consumed;
                continue;
            }
        }
        if rest.starts_with('*') || rest.starts_with('_') {
            let ch = rest.chars().next().unwrap_or('*');
            let marker_len = ch.len_utf8();
            if rest[marker_len..]
                .chars()
                .next()
                .map(|c| !c.is_whitespace())
                .unwrap_or(false)
            {
                let marker = if ch == '*' { "*" } else { "_" };
                if let Some(end) = rest[marker_len..].find(marker) {
                    if end > 0 {
                        push_buf(&mut out, &mut buf, base);
                        let inner = &rest[marker_len..marker_len + end];
                        out.push(Span::styled(
                            inner.to_string(),
                            base.patch(Style::default().add_modifier(Modifier::ITALIC)),
                        ));
                        i += marker_len + end + marker_len;
                        continue;
                    }
                }
            }
        }
        let ch = rest.chars().next().unwrap_or(' ');
        buf.push(ch);
        i += ch.len_utf8();
    }
    push_buf(&mut out, &mut buf, base);
    if out.is_empty() {
        out.push(Span::styled(String::new(), base));
    }
    out
}

fn push_buf(out: &mut Vec<Span<'static>>, buf: &mut String, style: Style) {
    if !buf.is_empty() {
        out.push(Span::styled(std::mem::take(buf), style));
    }
}

/// Parse `[label](url)` at the start of `text`. Returns the consumed bytes.
fn link(text: &str) -> Option<(&str, &str, usize)> {
    let close = text.find(']')?;
    let after = text.get(close + 1..)?;
    let rest = after.strip_prefix('(')?;
    let end = rest.find(')')?;
    let label = &text[1..close];
    let url = &rest[..end];
    Some((label, url, close + 1 + 1 + end + 1))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn theme() -> Theme {
        Theme {
            text: Color::White,
            heading: Color::Cyan,
            accent: Color::Cyan,
            code: Color::Green,
            code_bg: Color::Black,
            muted: Color::DarkGray,
            link: Color::Blue,
        }
    }

    fn plain(lines: &[StyledLine]) -> String {
        lines
            .iter()
            .map(|line| {
                line.spans
                    .iter()
                    .map(|span| span.content.as_ref())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn blocks_render_as_content_not_punctuation() {
        let src = "# Heading\n\n- one\n- two\n\n> quoted\n\n1. first\n\n```\nlet x = 1;\n```\n\n**bold** and *italic* and `code`";
        let lines = render(src, 60, theme());
        let text = plain(&lines);
        assert!(text.contains("Heading"), "{text}");
        assert!(!text.contains("# Heading"), "{text}");
        assert!(text.contains("• one"), "{text}");
        assert!(text.contains("▏ quoted"), "{text}");
        assert!(text.contains("1. first"), "{text}");
        assert!(text.contains("let x = 1;"), "{text}");
        assert!(!text.contains("```"), "a fence marker leaked: {text}");
        assert!(text.contains("bold"), "{text}");
        assert!(!text.contains("**bold**"), "{text}");
    }

    #[test]
    fn inline_markup_keeps_its_modifiers() {
        let lines = render("**bold** *italic* `code`", 40, theme());
        let spans: Vec<_> = lines.iter().flat_map(|l| l.spans.iter()).collect();
        assert!(spans
            .iter()
            .any(|s| s.content.contains("bold") && s.style.add_modifier == Modifier::BOLD));
        assert!(spans
            .iter()
            .any(|s| s.content.contains("italic") && s.style.add_modifier == Modifier::ITALIC));
        assert!(spans
            .iter()
            .any(|s| s.content.contains("code") && s.style.bg == Some(Color::Black)));
    }

    #[test]
    fn task_lists_and_links_render_without_source_markers() {
        let lines = render(
            "- [x] done\n- [ ] todo\n\n[docs](https://example.com/a)",
            60,
            theme(),
        );
        let text = plain(&lines);
        assert!(text.contains("☑ done"), "{text}");
        assert!(text.contains("☐ todo"), "{text}");
        assert!(text.contains("docs"), "{text}");
        assert!(!text.contains("](https://"), "{text}");
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        /// Arbitrary text, including malformed markdown and wide Unicode,
        /// renders without panicking and never exceeds the requested column.
        #[test]
        fn rendering_is_total_and_width_bounded(
            text in ".{0,3000}",
            width in 8usize..120,
        ) {
            let lines = render(&text, width, theme());
            prop_assert!(!lines.is_empty());
            for line in &lines {
                prop_assert!(
                    line.width() <= width,
                    "line {:?} is {} columns, cap {width}",
                    plain(std::slice::from_ref(line)),
                    line.width()
                );
            }
        }

        /// A fenced block is code data: its fence markers never reach the
        /// transcript, and its body survives as text.
        #[test]
        fn fenced_code_never_leaks_a_marker(
            body in "[^`\n]{0,200}",
            width in 12usize..100,
        ) {
            let src = format!("```rust\n{body}\n```");
            let text = plain(&render(&src, width, theme()));
            prop_assert!(!text.contains("```"));
            if !body.is_empty() {
                let first = body.chars().next().unwrap().to_string();
                prop_assert!(text.contains(&first), "code body disappeared: {text}");
            }
        }
    }
}
