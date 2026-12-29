use super::*;

use ratatui::layout::Rect;

#[derive(Debug, Clone, Default)]
pub(crate) struct ComposerLayout {
    
    pub(crate) inner: Rect,
    
    pub(crate) text_w: usize,
    
    pub(crate) ranges: Vec<(usize, usize)>,
    
    pub(crate) start_line: usize,
}

#[derive(Debug, Default)]
pub(crate) struct Composer {
    pub(crate) text: String,
    
    pub(crate) cursor: usize,
    pub(crate) history: Vec<String>,
    pub(crate) hist_pos: Option<usize>,
    pub(crate) saved: String,

    pub(crate) scroll: usize,
    
    pub(crate) selection_anchor: Option<usize>,
    
    pub(crate) preferred_col: Option<usize>,

    pub(crate) undo_stack: Vec<(String, usize)>,
    
    pub(crate) last_insert: bool,

    pub(crate) kill_ring: Vec<String>,
    
    pub(crate) last_kill: bool,
    
    pub(crate) yank_span: Option<(usize, usize)>,
    pub(crate) yank_idx: usize,
    
    pub(crate) jump: Option<bool>,
}

fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

pub(crate) fn floor_char_boundary(s: &str, i: usize) -> usize {
    if i >= s.len() {
        return s.len();
    }
    let mut j = i;
    while j > 0 && !s.is_char_boundary(j) {
        j -= 1;
    }
    j
}

impl Composer {
    fn floor(&mut self) {
        self.cursor = floor_char_boundary(&self.text, self.cursor).min(self.text.len());
    }

    pub(crate) fn snapshot(&mut self) {
        self.undo_stack.push((self.text.clone(), self.cursor));
        if self.undo_stack.len() > 100 {
            self.undo_stack.remove(0);
        }
    }

    fn note_kill(&mut self, killed: String, forward: bool) {
        if killed.is_empty() {
            return;
        }
        if self.last_kill {
            if let Some(front) = self.kill_ring.first_mut() {
                if forward {
                    front.push_str(&killed);
                } else {
                    *front = format!("{killed}{front}");
                }
                self.last_kill = true;
                return;
            }
        }
        self.kill_ring.insert(0, killed);
        self.kill_ring.truncate(50);
        self.last_kill = true;
        self.yank_idx = 0;
    }

    pub(crate) fn insert(&mut self, s: &str) {
        self.floor();
        let clean = s.replace("\r\n", "\n").replace('\r', "\n");
        let single_word =
            clean.chars().count() == 1 && clean.chars().next().is_some_and(is_word_char);
        if !(single_word && self.last_insert) {
            self.snapshot();
        }
        self.last_insert = single_word;
        self.last_kill = false;
        self.yank_span = None;
        self.delete_selection();
        self.text.insert_str(self.cursor, &clean);
        self.cursor += clean.len();
        self.hist_pos = None;
        self.scroll = 0;
        self.selection_anchor = None;
        self.preferred_col = None;
    }

    pub(crate) fn set_text(&mut self, s: &str) {
        self.snapshot();
        self.last_insert = false;
        self.last_kill = false;
        self.yank_span = None;
        self.text = s.replace("\r\n", "\n").replace('\r', "\n");
        self.cursor = self.text.len();
        self.hist_pos = None;
        self.scroll = 0;
        self.selection_anchor = None;
        self.preferred_col = None;
    }

    pub(crate) fn undo(&mut self) {
        let Some((text, cursor)) = self.undo_stack.pop() else {
            return;
        };
        self.text = text;
        self.cursor = cursor.min(self.text.len());
        self.floor();
        self.hist_pos = None;
        self.scroll = 0;
        self.selection_anchor = None;
        self.preferred_col = None;
        self.last_insert = false;
        self.last_kill = false;
        self.yank_span = None;
    }

    pub(crate) fn yank(&mut self) {
        let Some(text) = self.kill_ring.first().cloned() else {
            return;
        };
        self.snapshot();
        self.last_insert = false;
        self.last_kill = false;
        self.floor();
        self.delete_selection();
        let start = self.cursor;
        self.text.insert_str(start, &text);
        self.cursor = start + text.len();
        self.yank_span = Some((start, self.cursor));
        self.yank_idx = 0;
        self.hist_pos = None;
        self.scroll = 0;
        self.selection_anchor = None;
        self.preferred_col = None;
    }

    pub(crate) fn yank_pop(&mut self) {
        let Some((start, end)) = self.yank_span else {
            return;
        };
        if end > self.text.len()
            || start > end
            || !self.text.is_char_boundary(start)
            || !self.text.is_char_boundary(end)
        {

            self.yank_span = None;
            return;
        }
        if self.kill_ring.len() < 2 {
            return;
        }
        self.snapshot();
        self.yank_idx = (self.yank_idx + 1) % self.kill_ring.len();
        let text = self.kill_ring[self.yank_idx].clone();
        self.text.replace_range(start..end, &text);
        self.cursor = start + text.len();
        self.yank_span = Some((start, self.cursor));
        self.selection_anchor = None;
        self.preferred_col = None;
    }

    pub(crate) fn jump_to(&mut self, ch: char, forward: bool) -> bool {
        self.floor();
        if forward {
            if let Some(off) = self.text[self.cursor..]
                .char_indices()
                .skip(1)
                .find_map(|(i, c)| (c == ch).then_some(i))
            {
                let idx = self.cursor + off;
                self.cursor = idx + ch.len_utf8();
                self.selection_anchor = None;
                self.preferred_col = None;
                true
            } else {
                false
            }
        } else if let Some((idx, _)) = self.text[..self.cursor]
            .char_indices()
            .rev()
            .find(|(_, c)| *c == ch)
        {
            self.cursor = idx;
            self.selection_anchor = None;
            self.preferred_col = None;
            true
        } else {
            false
        }
    }

    pub(crate) fn move_left(&mut self) {
        self.floor();
        if self.cursor == 0 {
            return;
        }
        let mut prev = 0;
        for (i, _) in self.text.char_indices() {
            if i >= self.cursor {
                break;
            }
            prev = i;
        }
        self.cursor = prev;
        self.scroll = 0;
        self.selection_anchor = None;
        self.preferred_col = None;
    }

    pub(crate) fn move_right(&mut self) {
        self.floor();
        if self.cursor >= self.text.len() {
            return;
        }
        let mut next = self.text.len();
        for (i, _) in self.text.char_indices() {
            if i > self.cursor {
                next = i;
                break;
            }
        }
        self.cursor = next;
        self.scroll = 0;
        self.selection_anchor = None;
        self.preferred_col = None;
    }

    pub(crate) fn backspace(&mut self) {
        self.floor();
        if self.cursor == 0 && self.selection_range().is_none() {
            return;
        }
        self.snapshot();
        self.last_insert = false;
        self.last_kill = false;
        self.yank_span = None;
        if self.delete_selection() {
            self.hist_pos = None;
            return;
        }
        if self.cursor == 0 {
            return;
        }
        let mut prev = 0;
        for (i, _) in self.text.char_indices() {
            if i >= self.cursor {
                break;
            }
            prev = i;
        }
        self.text.drain(prev..self.cursor);
        self.cursor = prev;
        self.selection_anchor = None;
        self.hist_pos = None;
        self.scroll = 0;
        self.preferred_col = None;
    }

    pub(crate) fn kill_line(&mut self) {
        if self.text.is_empty() {
            return;
        }
        self.snapshot();
        let killed = std::mem::take(&mut self.text);
        self.note_kill(killed, false);
        self.cursor = 0;
        self.hist_pos = None;
        self.scroll = 0;
        self.selection_anchor = None;
        self.preferred_col = None;
        self.last_insert = false;
        self.yank_span = None;
    }

    pub(crate) fn delete_to_line_start(&mut self, width: usize) {
        self.floor();
        if self.delete_selection() {
            self.last_kill = false;
            return;
        }
        let start = self.line_start_byte(width);
        if start >= self.cursor {
            return;
        }
        self.snapshot();
        let killed: String = self.text[start..self.cursor].to_string();
        self.text.drain(start..self.cursor);
        self.cursor = start;
        self.selection_anchor = None;
        self.note_kill(killed, false);
        self.hist_pos = None;
        self.scroll = 0;
        self.preferred_col = None;
        self.last_insert = false;
        self.yank_span = None;
    }

    pub(crate) fn delete_to_line_end(&mut self, width: usize) {
        self.floor();
        if self.delete_selection() {
            self.last_kill = false;
            return;
        }
        let end = self.line_end_byte(width);
        if end <= self.cursor {
            return;
        }
        self.snapshot();
        let killed: String = self.text[self.cursor..end].to_string();
        self.text.drain(self.cursor..end);
        self.selection_anchor = None;
        self.note_kill(killed, true);
        self.hist_pos = None;
        self.scroll = 0;
        self.preferred_col = None;
        self.last_insert = false;
        self.yank_span = None;
    }

    pub(crate) fn submit(&mut self) -> Option<String> {
        let line = self.text.trim().to_string();
        self.text.clear();
        self.cursor = 0;
        self.hist_pos = None;
        self.saved.clear();
        self.scroll = 0;
        self.selection_anchor = None;
        self.preferred_col = None;
        self.undo_stack.clear();
        self.last_insert = false;
        self.last_kill = false;
        self.yank_span = None;
        self.jump = None;
        if line.is_empty() {
            return None;
        }
        if self.history.last().map(|h| h != &line).unwrap_or(true) {
            self.history.push(line.clone());
        }
        Some(line)
    }

    pub(crate) fn recall(&mut self, older: bool) {
        if self.history.is_empty() {
            return;
        }
        self.yank_span = None;
        self.last_insert = false;
        match self.hist_pos {
            None if older => {
                self.saved = std::mem::take(&mut self.text);
                self.hist_pos = Some(self.history.len() - 1);
            }
            Some(i) => {
                let next = if older { i.saturating_sub(1) } else { i + 1 };
                if next >= self.history.len() {
                    self.text = std::mem::take(&mut self.saved);
                    self.hist_pos = None;
                } else {
                    self.hist_pos = Some(next);
                }
            }
            None => return,
        }
        if let Some(i) = self.hist_pos {
            self.text = self.history[i].clone();
        }
        self.cursor = self.text.len();
        self.scroll = 0;
        self.selection_anchor = None;
        self.yank_span = None;
        self.preferred_col = None;
    }

    pub(crate) fn selection_range(&self) -> Option<(usize, usize)> {
        let anchor = self.selection_anchor?;
        if anchor == self.cursor {
            None
        } else {
            Some((anchor.min(self.cursor), anchor.max(self.cursor)))
        }
    }

    pub(crate) fn set_cursor(&mut self, byte: usize, keep_selection: bool) {
        self.floor();
        self.cursor = floor_char_boundary(&self.text, byte).min(self.text.len());
        if !keep_selection {
            self.selection_anchor = None;
        }
        self.scroll = 0;
        self.preferred_col = None;
    }

    pub(crate) fn begin_selection(&mut self) {
        if self.selection_anchor.is_none() {
            self.selection_anchor = Some(self.cursor);
        }
    }

    pub(crate) fn extend_to(&mut self, byte: usize) {
        self.begin_selection();
        self.cursor = floor_char_boundary(&self.text, byte).min(self.text.len());
        self.scroll = 0;
        self.preferred_col = None;
    }

    fn delete_selection(&mut self) -> bool {
        let Some((start, end)) = self.selection_range() else {
            return false;
        };
        self.text.drain(start..end);
        self.cursor = start;
        self.selection_anchor = None;
        self.yank_span = None;
        self.scroll = 0;
        self.preferred_col = None;
        true
    }

    pub(crate) fn delete_forward(&mut self) {
        self.floor();
        if self.selection_range().is_none() && self.cursor >= self.text.len() {
            return;
        }
        self.snapshot();
        self.last_insert = false;
        self.last_kill = false;
        self.yank_span = None;
        if self.delete_selection() {
            self.hist_pos = None;
            return;
        }
        if self.cursor >= self.text.len() {
            return;
        }
        let end = self.text[self.cursor..]
            .chars()
            .next()
            .map(|c| self.cursor + c.len_utf8())
            .unwrap_or(self.cursor);
        self.text.drain(self.cursor..end);
        self.hist_pos = None;
        self.scroll = 0;
        self.preferred_col = None;
    }

    fn visual_pos(&self, width: usize) -> (usize, usize) {
        let ranges = composer_wrap(&self.text, width);
        let line = ranges
            .iter()
            .position(|(start, end)| self.cursor >= *start && self.cursor <= *end)
            .unwrap_or(ranges.len().saturating_sub(1));
        let (start, _) = ranges[line];
        let col = unicode_width::UnicodeWidthStr::width(&self.text[start..self.cursor]);
        (line, col)
    }

    pub(crate) fn byte_at_visual(&self, width: usize, line: usize, col: usize) -> usize {
        let ranges = composer_wrap(&self.text, width);
        let Some((start, end)) = ranges.get(line).copied() else {
            return self.text.len();
        };
        if col == 0 {
            return start;
        }
        let mut used = 0usize;
        for (offset, ch) in self.text[start..end].char_indices() {
            let w = unicode_width::UnicodeWidthChar::width(ch).unwrap_or(1);
            if used + w > col {
                return start + offset;
            }
            used += w;
        }
        end
    }

    pub(crate) fn move_vertical(&mut self, width: usize, delta: isize) -> bool {
        let ranges = composer_wrap(&self.text, width);
        let (line, col) = self.visual_pos(width);
        if delta < 0 && line == 0 {
            return false;
        }
        if delta > 0 && line + 1 >= ranges.len() {
            return false;
        }
        let target = (line as isize + delta) as usize;
        let preferred = self.preferred_col.unwrap_or(col);
        if self.preferred_col.is_none() {
            self.preferred_col = Some(col);
        }
        self.cursor = self.byte_at_visual(width, target, preferred);
        self.scroll = 0;
        true
    }

    pub(crate) fn extend_vertical(&mut self, width: usize, delta: isize) -> bool {
        let before = self.cursor;
        self.begin_selection();
        let moved = self.move_vertical(width, delta);
        if moved {
            self.selection_anchor = Some(self.selection_anchor.unwrap_or(before));
        }
        moved
    }

    pub(crate) fn byte_left(&self, _width: usize) -> usize {
        self.text[..self.cursor]
            .char_indices()
            .next_back()
            .map(|(i, _)| i)
            .unwrap_or(self.cursor)
    }

    pub(crate) fn byte_right(&self, _width: usize) -> usize {
        self.text[self.cursor..]
            .chars()
            .next()
            .map(|c| self.cursor + c.len_utf8())
            .unwrap_or(self.cursor)
    }

    pub(crate) fn line_start_byte(&self, width: usize) -> usize {
        let ranges = composer_wrap(&self.text, width);
        ranges
            .iter()
            .find(|(start, end)| self.cursor >= *start && self.cursor <= *end)
            .map(|(start, _)| *start)
            .unwrap_or(self.cursor)
    }

    pub(crate) fn line_end_byte(&self, width: usize) -> usize {
        let ranges = composer_wrap(&self.text, width);
        ranges
            .iter()
            .find(|(start, end)| self.cursor >= *start && self.cursor <= *end)
            .map(|(_, end)| *end)
            .unwrap_or(self.cursor)
    }

    pub(crate) fn line_start(&mut self, width: usize) {
        self.cursor = self.line_start_byte(width);
        self.scroll = 0;
        self.selection_anchor = None;
        self.preferred_col = None;
    }

    pub(crate) fn line_end(&mut self, width: usize) {
        self.cursor = self.line_end_byte(width);
        self.scroll = 0;
        self.selection_anchor = None;
        self.preferred_col = None;
    }

    pub(crate) fn word_left(&mut self) {
        let mut i = self.cursor;
        while i > 0 {
            let Some((p, ch)) = self.text[..i].char_indices().next_back() else {
                break;
            };
            if is_word_char(ch) {
                break;
            }
            i = p;
        }
        while i > 0 {
            let Some((p, ch)) = self.text[..i].char_indices().next_back() else {
                break;
            };
            if !is_word_char(ch) {
                break;
            }
            i = p;
        }
        self.cursor = i;
        self.scroll = 0;
        self.selection_anchor = None;
        self.preferred_col = None;
    }

    pub(crate) fn word_right(&mut self) {
        let mut i = self.cursor;
        while i < self.text.len() {
            let Some(ch) = self.text[i..].chars().next() else {
                break;
            };
            if is_word_char(ch) {
                break;
            }
            i += ch.len_utf8();
        }
        while i < self.text.len() {
            let Some(ch) = self.text[i..].chars().next() else {
                break;
            };
            if !is_word_char(ch) {
                break;
            }
            i += ch.len_utf8();
        }
        self.cursor = i;
        self.scroll = 0;
        self.selection_anchor = None;
        self.preferred_col = None;
    }

    pub(crate) fn delete_word_forward(&mut self) {
        if self.delete_selection() {
            self.last_kill = false;
            return;
        }
        let start = self.cursor;
        self.word_right();
        let end = self.cursor;
        self.cursor = start;
        if end > start {
            self.snapshot();
            let killed: String = self.text[start..end].to_string();
            self.text.drain(start..end);
            self.note_kill(killed, true);
        }
        self.hist_pos = None;
        self.scroll = 0;
        self.preferred_col = None;
        self.last_insert = false;
        self.yank_span = None;
    }

    pub(crate) fn delete_word_back(&mut self) {
        if self.delete_selection() {
            self.last_kill = false;
            return;
        }
        let end = self.cursor;
        self.word_left();
        let start = self.cursor;
        if end > start {
            self.snapshot();
            let killed: String = self.text[start..end].to_string();
            self.text.drain(start..end);
            self.note_kill(killed, false);
        }
        self.cursor = start;
        self.hist_pos = None;
        self.scroll = 0;
        self.preferred_col = None;
        self.last_insert = false;
        self.yank_span = None;
    }

    pub(crate) fn word_range_at(&self, byte: usize) -> (usize, usize) {
        let byte = floor_char_boundary(&self.text, byte).min(self.text.len());
        let mut start = byte;
        let mut end = byte;
        while start > 0 {
            let Some((p, ch)) = self.text[..start].char_indices().next_back() else {
                break;
            };
            if !is_word_char(ch) {
                break;
            }
            start = p;
        }
        while end < self.text.len() {
            let Some(ch) = self.text[end..].chars().next() else {
                break;
            };
            if !is_word_char(ch) {
                break;
            }
            end += ch.len_utf8();
        }
        if start == end {
            let ch = self.text[byte..].chars().next();
            if let Some(ch) = ch {
                end = byte + ch.len_utf8();
            }
        }
        (start, end)
    }

    pub(crate) fn scroll_up(&mut self, lines: usize) {
        self.scroll = self.scroll.saturating_add(lines);
    }

    pub(crate) fn scroll_down(&mut self, lines: usize) {
        self.scroll = self.scroll.saturating_sub(lines);
    }
}

pub(crate) fn sanitize_paste(text: &str, max: usize) -> (String, bool) {
    let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
    let mut clean = String::new();
    for c in normalized.chars() {
        match c {
            '\n' => clean.push('\n'),
            '\t' => clean.push_str("    "),
            c if c.is_control() => {}
            c => clean.push(c),
        }
    }
    if clean.len() <= max {
        return (clean, false);
    }
    let mut end = max.min(clean.len());
    while end > 0 && !clean.is_char_boundary(end) {
        end -= 1;
    }
    clean.truncate(end);
    (clean, true)
}
