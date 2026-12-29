use super::*;

use lantern_core::storage::models::SessionRow;
use lantern_core::storage::Db;

pub(crate) struct SessionPicker {
    pub(crate) items: Vec<SessionRow>,
    pub(crate) sel: usize,
    pub(crate) confirm_delete: bool,
    pub(crate) query: String,
}

impl SessionPicker {
    pub(crate) fn filtered(&self) -> Vec<SessionRow> {
        let q = self.query.trim().to_ascii_lowercase();
        if q.is_empty() {
            return self.items.clone();
        }
        self.items
            .iter()
            .filter(|s| {
                s.title.to_ascii_lowercase().contains(&q)
                    || s.id.to_ascii_lowercase().contains(&q)
                    || s.target
                        .as_deref()
                        .unwrap_or("")
                        .to_ascii_lowercase()
                        .contains(&q)
            })
            .cloned()
            .collect()
    }

    pub(crate) fn selected(&self) -> Option<SessionRow> {
        self.filtered()
            .get(self.sel.min(self.filtered().len().saturating_sub(1)))
            .cloned()
    }
}

pub(crate) enum PickerAction {
    Switch(SessionRow),
    New,
    Delete(String),
}

fn history_path(root: &std::path::Path) -> std::path::PathBuf {
    root.join("chat-history.txt")
}

pub(crate) fn load_history(root: &std::path::Path) -> Vec<String> {
    let Ok(text) = std::fs::read_to_string(history_path(root)) else {
        return Vec::new();
    };
    text.lines()
        .rev()
        .take(500)
        .map(|line| {
            line.replace("\\\\", "\u{1}")
                .replace("\\n", "\n")
                .replace("\u{1}", "\\")
        })
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect()
}

fn persist_history(root: &std::path::Path, history: &[String]) {
    let tail: Vec<String> = history
        .iter()
        .rev()
        .take(500)
        .map(|h| {
            let clean: String = h
                .chars()
                .filter(|c| *c == '\n' || !c.is_control())
                .collect();
            clean.replace('\\', "\\\\").replace('\n', "\\n")
        })
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    let _ = std::fs::write(history_path(root), tail.join("\n"));
}

pub(crate) fn welcome_text() -> String {
    format!(
        "lantern chat v{}\nJust type what you want — target and scope are inferred, and plain questions are answered directly. \n`/` commands (one Enter runs) · `!` shell · `@` files · `?` keys · Esc aborts · alt+enter queues a follow-up.",
        env!("CARGO_PKG_VERSION")
    )
}

pub(crate) fn config_from_row(row: &SessionRow) -> Session {
    Session {
        target: row.target.clone(),
        scope: row.scope.clone(),
        roles: row.roles.clone(),
        offensive: row.offensive,
        dry_run: row.dry_run,
        steps: row.steps,
    }
}

pub(crate) fn save_session(ui: &mut Ui) {
    let mut row = ui.session_row.clone();
    row.target = ui.session.target.clone();
    row.scope = ui.session.scope.clone();
    row.roles = ui.session.roles.clone();
    row.offensive = ui.session.offensive;
    row.dry_run = ui.session.dry_run;
    row.steps = ui.session.steps;
    let file = TranscriptFile {
        archived: ui.archived.clone(),
        entries: ui.entries.clone(),
    };
    row.transcript = serde_json::to_string(&file).unwrap_or_else(|_| "[]".into());
    if let Err(e) = ui.db.update_session(&row) {
        tracing::warn!(error = %e, "could not save chat session");
    }
    ui.session_row = row;
    persist_history(&ui.history_root, &ui.composer.history.clone());
}

pub(crate) fn session_is_pristine(row: &SessionRow) -> bool {
    if row.target.is_some() || row.scope.is_some() {
        return false;
    }
    if !matches!(row.title.as_str(), "Untitled" | "New session") {
        return false;
    }
    match serde_json::from_str::<TranscriptFile>(&row.transcript) {
        Ok(tf) => tf.entries.is_empty()
            || (tf.entries.len() == 1 && tf.entries[0].kind == Kind::Assistant),
        Err(_) => {
            match serde_json::from_str::<Vec<Entry>>(&row.transcript) {
                Ok(entries) => {
                    entries.is_empty() || (entries.len() == 1 && entries[0].kind == Kind::Assistant)
                }
                Err(_) => false,
            }
        }
    }
}

pub(crate) fn prune_pristine_sessions(db: &Db, keep: &str) {
    if let Ok(rows) = db.list_sessions(500) {
        for row in rows {
            if row.id != keep && session_is_pristine(&row) {
                let _ = db.delete_session(&row.id);
            }
        }
    }
}

pub(crate) fn session_with_overrides(mut row: SessionRow, session: &Session) -> SessionRow {
    if session.target.is_some() {
        row.target = session.target.clone();
    }
    if session.scope.is_some() {
        row.scope = session.scope.clone();
    }
    if session.roles.is_some() {
        row.roles = session.roles.clone();
    }
    if session.offensive {
        row.offensive = true;
    }
    if session.dry_run {
        row.dry_run = true;
    }
    if session.steps.is_some() {
        row.steps = session.steps;
    }
    row
}

pub(crate) fn apply_row(ui: &mut Ui, row: SessionRow) {
    ui.session = config_from_row(&row);
    let parsed: Result<TranscriptFile, _> = serde_json::from_str(&row.transcript);
    let (archived, entries) = match parsed {
        Ok(tf) => (tf.archived, tf.entries),
        Err(_) => (
            Vec::new(),
            serde_json::from_str::<Vec<Entry>>(&row.transcript).unwrap_or_default(),
        ),
    };
    ui.archived = archived;
    ui.entries = entries;
    ui.wrap_cache = None;
    ui.trim_entries();
    ui.session_row = row;
    ui.session_picker = None;
    ui.follow = true;
    ui.scroll = 0;
    ui.usage = None;
    ui.trail.clear();
}

pub(crate) fn switch_session(ui: &mut Ui, row: SessionRow) -> anyhow::Result<()> {
    if ui.run.is_some() {
        ui.notice("finish or abort the running flow before switching sessions");
        return Ok(());
    }
    save_session(ui);
    let title = row.title.clone();
    apply_row(ui, row);
    ui.push(Kind::System, format!("session → {title}"));
    save_session(ui);
    Ok(())
}

pub(crate) fn start_new_session(ui: &mut Ui, title: &str) -> anyhow::Result<()> {
    if ui.run.is_some() {
        ui.notice("finish or abort the running flow before starting a session");
        return Ok(());
    }
    save_session(ui);

    if session_is_pristine(&ui.session_row) {
        if !title.trim().is_empty() && !matches!(title, "Untitled" | "New session") {
            ui.session_row.title = title.trim().to_string();
        }
        ui.session = Session::default();
        ui.entries.clear();
        ui.push(Kind::Assistant, welcome_text());
        prune_pristine_sessions(&ui.db, &ui.session_row.id);
        save_session(ui);

        ui.trail.push("new session ready".into());
        return Ok(());
    }
    let row = ui.db.create_session(title)?;
    ui.session = Session::default();
    apply_row(ui, row);
    ui.entries.clear();
    ui.push(Kind::Assistant, welcome_text());
    prune_pristine_sessions(&ui.db, &ui.session_row.id);
    save_session(ui);
    Ok(())
}

pub(crate) fn delete_session(ui: &mut Ui, id: &str) -> anyhow::Result<()> {
    if ui.run.is_some() {
        ui.notice("finish or abort the running flow before deleting a session");
        return Ok(());
    }
    save_session(ui);
    if !ui.db.delete_session(id)? {
        ui.notice(format!("no such session: {id}"));
        return Ok(());
    }
    if id == ui.session_row.id {

        match ui.db.latest_session()? {
            Some(row) => {
                let title = row.title.clone();
                apply_row(ui, row);
                ui.trail
                    .push(format!("deleted session {id} · switched to {title}"));
            }
            None => {
                let row = ui.db.create_session("New session")?;
                ui.session = Session::default();
                apply_row(ui, row);
                ui.entries.clear();
                ui.push(Kind::Assistant, welcome_text());
                ui.trail.push(format!("deleted session {id} · new session"));
            }
        }
        prune_pristine_sessions(&ui.db, &ui.session_row.id);
        save_session(ui);
    } else {
        prune_pristine_sessions(&ui.db, &ui.session_row.id);
        ui.trail.push(format!("deleted session {id}"));
    }
    Ok(())
}
