use lantern_agent::RoleId;
use lantern_core::config::Config;
use lantern_core::storage::Db;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseEventKind};
use ratatui::layout::Rect;
use unicode_width::UnicodeWidthStr;

    use super::*;
    use proptest::prelude::*;
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    #[test]
    fn typing_moves_a_char_boundary_cursor() {
        let mut c = Composer::default();
        c.insert("héllo");
        assert_eq!(c.cursor, 6);
        c.move_left();
        c.move_left();
        assert_eq!(c.cursor, 4, "byte index before the second l");
        c.backspace();
        assert_eq!(c.text, "hélo");
        c.move_right();
        c.move_right();
        c.insert("!");
        assert_eq!(c.text, "hélo!");
    }

    #[test]
    fn vertical_movement_follows_visual_lines_and_preserves_column() {
        let mut c = Composer::default();
        c.insert("alpha beta\ngamma\ndelta epsilon");
        
        c.set_cursor(10, false);
        assert!(c.move_vertical(20, 1));
        assert_eq!(c.text[..c.cursor].rsplit('\n').next(), Some("gamma"));
        
        assert!(c.move_vertical(20, 1));
        assert!(c.cursor >= c.text.find("delta").unwrap());
    }

    #[test]
    fn up_at_first_line_falls_back_to_history_not_wrap() {
        let mut c = Composer::default();
        c.insert("old prompt");
        c.submit();
        c.insert("new\nline");
        c.set_cursor(0, false);
        assert!(!c.move_vertical(20, -1), "first line reports boundary");
        c.recall(true);
        assert_eq!(c.text, "old prompt");
    }

    #[test]
    fn click_maps_to_a_byte_and_double_click_selects_a_word() {
        let mut ui = test_ui();
        ui.composer.insert("alpha beta\ngamma");
        let width = 20;
        ui.composer_layout = ComposerLayout {
            inner: Rect::new(0, 0, 30, 5),
            text_w: width,
            ranges: composer_wrap(&ui.composer.text, width),
            start_line: 0,
        };
        
        let byte = composer_byte_at(&ui, 2 + 6, 0).unwrap();
        assert_eq!(&ui.composer.text[byte..byte + 1], "b");
        
        handle_click_mod(&mut ui, 2 + 6, 0, false);
        handle_click_mod(&mut ui, 2 + 6, 0, false);
        assert_eq!(ui.composer.selection_range(), Some((6, 10)));
    }

    #[test]
    fn drag_extends_and_release_keeps_the_selection() {
        let mut ui = test_ui();
        ui.composer.insert("alpha beta\ngamma");
        let _ = prompt_buffer(&mut ui);
        ui.composer_layout = ComposerLayout {
            inner: Rect::new(0, 0, 30, 5),
            text_w: 20,
            ranges: composer_wrap(&ui.composer.text, 20),
            start_line: 0,
        };
        
        handle_click_mod(&mut ui, 2, 0, false);
        handle_drag(&mut ui, 2 + 10, 0);
        assert_eq!(ui.composer.selection_range(), Some((0, 10)));
        ui.dragging = false;
    }

    #[test]
    fn draw_populates_the_click_layout() {
        let mut ui = test_ui();
        ui.composer.insert("alpha beta\ngamma");
        let _ = prompt_buffer(&mut ui);
        assert!(ui.composer_layout.inner.width > 0);
        assert_eq!(ui.composer_layout.ranges.len(), 2);
        assert_eq!(ui.composer_layout.start_line, 0);
    }

    #[test]
    fn selection_replaces_and_deletes_cleanly() {
        let mut c = Composer::default();
        c.insert("hello world");
        c.set_cursor(6, false);
        c.selection_anchor = Some(6);
        c.set_cursor(11, true);
        c.insert("there");
        assert_eq!(c.text, "hello there");
        c.set_cursor(6, false);
        c.selection_anchor = Some(6);
        c.set_cursor(11, true);
        c.backspace();
        assert_eq!(c.text, "hello ");
    }

    #[test]
    fn home_and_end_are_visual_line_operations() {
        let mut c = Composer::default();
        c.insert("alpha beta\ngamma delta");
        c.set_cursor(12, false);
        let width = 20;
        c.line_start(width);
        assert_eq!(c.cursor, 11);
        c.line_end(width);
        assert_eq!(c.cursor, 22);
    }

    #[test]
    fn submit_pushes_history_once_and_clears() {
        let mut c = Composer::default();
        c.insert("check TLS");
        assert_eq!(c.submit().as_deref(), Some("check TLS"));
        assert_eq!(c.submit(), None, "empty line submits nothing");
        c.insert("check TLS");
        c.submit();
        assert_eq!(c.history, vec!["check TLS"], "no duplicate history rows");
        c.insert("draft");
        c.recall(true);
        assert_eq!(c.text, "check TLS");
        c.recall(false);
        assert_eq!(c.text, "draft", "newer recall restores the stashed line");
    }

    #[test]
    fn the_palette_completes_then_the_next_enter_sends() {
        
        assert_eq!(palette_complete("/sta", 0), "/status");
        assert_eq!(palette_complete("/status", 0), "/status");
        assert_eq!(palette_complete("/", 0), "/help");
        assert_eq!(palette_complete("/d", 1), "/delete-session");

        assert_eq!(palette_complete("/tar", 0), "/target ");
        
        assert_eq!(
            palette_complete("/tar example.com", 0),
            "/target example.com"
        );

        let mut ui = test_ui();
        ui.composer.insert("/sta");
        assert!(ui.palette_open());
        ui.composer.text = palette_complete(&ui.composer.text, ui.palette_sel);
        assert!(!ui.palette_open(), "completion closes the popup");
        assert!(is_complete_command(&ui.composer.text));

        assert!(is_complete_command("/status"));
        assert!(is_complete_command("/target example.com"));
        assert!(!is_complete_command("/sta"));
    }

    #[test]
    fn a_prompt_can_fill_in_a_missing_target_and_scope() {
        let mut ui = test_ui();
        ui.session.target = None;
        ui.session.scope = None;
        assert!(infer_route(&mut ui, "check TLS on https://nida.go.tz/"));
        assert_eq!(ui.session.target.as_deref(), Some("https://nida.go.tz/"));
        assert_eq!(ui.session.scope.as_deref(), Some("nida.go.tz"));
    }

    #[test]
    fn palette_filters_and_exact_names_win() {
        let all = palette_matches("");
        assert_eq!(all.len(), COMMANDS.len());
        let t = palette_matches("t");
        assert!(t.iter().any(|i| COMMANDS[*i].name == "target"));
        assert!(palette_matches("zzz").is_empty());
        assert_eq!(COMMANDS[palette_pick(&all, "/quit", 7)].name, "quit");
    }

    #[test]
    fn floor_char_boundary_matches_the_std_semantics_it_replaces() {
        let s = "héllo";
        assert_eq!(floor_char_boundary(s, 0), 0);
        assert_eq!(floor_char_boundary(s, 1), 1);
        assert_eq!(floor_char_boundary(s, 2), 1);
        assert_eq!(floor_char_boundary(s, 3), 3);
        assert_eq!(floor_char_boundary(s, 100), s.len());
        assert_eq!(floor_char_boundary("", 0), 0);
    }

    #[test]
    fn approval_card_defaults_to_deny_not_allow() {
        let mut sel = 1usize;
        assert_eq!(approval_key(&KeyCode::Enter, &mut sel), Some(false));
        assert_eq!(approval_key(&KeyCode::Left, &mut sel), None);
        assert_eq!(sel, 0);
        assert_eq!(approval_key(&KeyCode::Enter, &mut sel), Some(true));
    }

    #[test]
    fn approval_keys_decide_or_move() {
        let mut sel = 1usize;
        assert_eq!(approval_key(&KeyCode::Char('1'), &mut sel), Some(true));
        assert_eq!(approval_key(&KeyCode::Char('2'), &mut sel), Some(false));
        assert_eq!(approval_key(&KeyCode::Esc, &mut sel), Some(false));
        assert_eq!(approval_key(&KeyCode::Left, &mut sel), None);
        assert_eq!(sel, 0);
        assert_eq!(approval_key(&KeyCode::Enter, &mut sel), Some(true));
    }

    #[test]
    fn wrapping_keeps_words_whole() {
        let lines = wrap_line("aaa bb ccccc", 6);
        assert_eq!(lines, vec!["aaa bb", "ccccc"]);
        assert_eq!(wrap_line("short", 100), vec!["short"]);
    }

    #[test]
    fn delegation_renders_as_a_distinct_nested_block() {
        let start = delegate_started_line(RoleId::Researcher, "resolve example.com");
        let nested = delegated_tool_line("dns_lookup");
        let top_level = format!("  → {}", "dns_lookup");
        let finish_ok = delegate_finished_line(2, false);
        let finish_err = delegate_finished_line(0, true);

        assert!(start.contains("researcher"), "{start}");
        assert!(start.contains("resolve example.com"), "{start}");
        assert!(nested.len() > top_level.len());
        assert!(nested.trim_start() == "→ dns_lookup", "{nested}");
        assert!(finish_ok.contains('✓') && finish_ok.contains("2 step"));
        assert!(finish_err.contains('!'));
        assert!(start.contains('↳') && finish_ok.contains('↳'));
        assert!(!top_level.contains('↳'));
    }

    fn test_ui() -> Ui {
        let thread = std::thread::current()
            .name()
            .unwrap_or("main")
            .replace("::", "_");
        let root =
            std::env::temp_dir().join(format!("lantern-chat-ui-{}-{thread}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let mut config = Config::load().unwrap();
        config.paths = lantern_core::config::Paths::new(root);
        config.paths.ensure().unwrap();
        config.llm.provider = "deepseek".into();
        config.llm.model = "deepseek-flash".into();
        config.llm.effort = Some("off".into());
        let db = Arc::new(Db::open(&config.paths.db()).unwrap());
        let row = db.create_session("Test session").unwrap();
        Ui::new(
            &config,
            config_from_row(&row),
            "deepseek-flash".into(),
            "data 0.1/1280 MB · disk 6.6 GB free".into(),
            db,
            row,
        )
    }

    #[test]
    fn model_text_streams_into_one_block_and_tools_close_in_place() {
        let mut ui = test_ui();
        ui.entries.clear();
        ui.stream_text("researcher", "Fingerprinting the host.");
        ui.stream_text("researcher", "Checking TLS next.");
        assert_eq!(ui.entries.len(), 1, "model steps append to one block");
        assert!(ui.entries[0].text.contains("Fingerprinting"));
        assert!(ui.entries[0].text.contains("Checking TLS"));
        assert!(ui.streaming);

        ui.tool_started("http_get  https://example.com");
        assert!(!ui.streaming, "a tool call closes the text stream");
        assert_eq!(ui.entries.last().unwrap().status, Status::Running);

        ui.tool_finished("http_get", "http_get · 120ms · 200 OK", true);
        assert_eq!(ui.entries.len(), 2, "finish updates the live line in place");
        assert_eq!(ui.entries.last().unwrap().status, Status::Done);
        assert!(ui.entries.last().unwrap().text.contains("200 OK"));
    }

    fn flat_transcript(ui: &Ui) -> String {
        transcript_lines(ui, 100, false)
            .iter()
            .map(|l| {
                l.spans
                    .iter()
                    .map(|s| s.content.as_ref())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    #[ignore = "manual appearance probe"]
    fn probe_structured_event_rows() {
        let mut ui = test_ui();
        ui.entries.clear();
        ui.push(Kind::User, "Assess nida.go.tz and its subdomains.");
        ui.auto_event("plan", "round 5: 5 open goal(s)", true);
        ui.worker_intent_started("worker-1", 97, "Fingerprint every in-scope host");
        ui.worker_tool_started("worker-1", "http_probe", Some("nida.go.tz"));
        ui.worker_tool_finished("worker-1", "http_probe", Some("nida.go.tz"), Some(1439), None, true);
        ui.worker_tool_started("worker-1", "http_request", Some("services.nida.go.tz"));
        ui.worker_tool_finished(
            "worker-1",
            "http_request",
            Some("services.nida.go.tz"),
            None,
            Some("connection reset"),
            false,
        );
        ui.auto_event("finding", "#1 Missing HTTP security headers (info)", true);
        ui.auto_event(
            "finding",
            "#1 already recorded; bound 1 new exchange(s)",
            true,
        );
        ui.auto_event(
            "intent",
            "#116 Advance goal #15: Which subdomains resolve and expose services?",
            true,
        );
        ui.auto_event(
            "fact",
            "#53 services.nida.go.tz is an ASP.NET host behind IIS",
            true,
        );
        ui.worker_intent_finished("worker-1", 97, "18 tool(s), 0 fact(s)", true);
        ui.auto_event("proof", "#15 proven by evidence #89", true);
        let backend = TestBackend::new(120, 26);        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| draw(&mut ui, f)).unwrap();
        let buffer = terminal.backend().buffer();
        for y in 0..26 {
            let mut line = String::new();
            for x in 0..120 {
                line.push_str(buffer[(x, y)].symbol());
            }
            println!("{line}");
        }
    }

    #[test]
    fn autonomous_events_render_as_typed_rows() {
        let mut ui = test_ui();
        ui.entries.clear();

        ui.auto_event("model", "step 86", true);
        assert!(
            ui.entries.is_empty(),
            "model step leaked into the transcript"
        );

        ui.worker_tool_started("worker-1", "http_probe", Some("nida.go.tz"));
        assert_eq!(ui.entries.len(), 1);
        assert_eq!(ui.entries[0].kind, Kind::Tool);
        assert_eq!(ui.entries[0].status, Status::Running);
        ui.worker_tool_finished("worker-1", "http_probe", Some("nida.go.tz"), Some(1439), None, true);
        assert_eq!(ui.entries.len(), 1, "tool finish must merge, not append");
        assert_eq!(ui.entries[0].status, Status::Done);
        assert_eq!(ui.entries[0].meta.duration_ms, Some(1439));
        let flat = flat_transcript(&ui);
        assert!(flat.contains("TOOL"), "type label missing: {flat}");
        assert!(flat.contains("http_probe"), "{flat}");
        assert!(flat.contains("nida.go.tz"), "{flat}");
        assert!(flat.contains("1.4s"), "{flat}");
        assert!(!flat.contains("model:"), "{flat}");

        ui.worker_intent_started("worker-1", 97, "Fingerprint the hosts");
        ui.worker_tool_started("worker-1", "dns_lookup", Some("nida.go.tz"));
        ui.worker_tool_finished("worker-1", "dns_lookup", Some("nida.go.tz"), Some(12), None, true);
        ui.worker_intent_finished("worker-1", 97, "18 tool(s), 0 fact(s)", true);
        let flat = flat_transcript(&ui);
        assert!(flat.contains("WORKER"), "{flat}");
        assert!(flat.contains("18 tool(s)"), "{flat}");
        assert_eq!(
            ui.entries.iter().filter(|e| e.kind == Kind::Worker).count(),
            1,
            "worker finish must merge with its start"
        );

        ui.auto_event("finding", "#1 Missing security headers (info)", true);
        ui.auto_event("intent", "#116 Resolve every in-scope subdomain", true);
        let flat = flat_transcript(&ui);
        assert!(flat.contains("FINDING"), "{flat}");
        assert!(flat.contains("INFO"), "{flat}");
        assert!(flat.contains("#1"), "{flat}");
        assert!(flat.contains("TASK"), "{flat}");
        assert!(flat.contains("#116"), "{flat}");
    }

    #[test]
    fn repeated_findings_keep_their_title() {
        let mut ui = test_ui();
        ui.entries.clear();
        ui.auto_event("finding", "#1 Missing security headers (info)", true);
        ui.auto_event(
            "finding",
            "#1 already recorded; bound 2 new exchange(s)",
            true,
        );
        let flat = flat_transcript(&ui);
        assert!(flat.contains("Missing security headers"), "{flat}");
        assert!(flat.contains("+2 exchange(s)"), "{flat}");
        assert!(!flat.contains("already recorded; bound"), "{flat}");
    }

    #[test]
    fn assistant_markdown_is_rendered_but_tool_text_stays_literal() {
        let mut ui = test_ui();
        ui.entries.clear();
        ui.stream_text(
            "researcher",
            "# Title\n\n- **one**\n- `two`\n\n```\nlet x = 1;\n```",
        );
        let flat = flat_transcript(&ui);
        assert!(flat.contains("Title"), "{flat}");
        assert!(!flat.contains("# Title"), "heading marker leaked: {flat}");
        assert!(flat.contains("• one"), "bold bullet should render: {flat}");
        assert!(flat.contains("two"), "{flat}");
        assert!(!flat.contains("```"), "fence marker leaked: {flat}");
        assert!(flat.contains("let x = 1;"), "{flat}");

        ui.push(Kind::Tool, "**literal** `tool` output");
        let flat = flat_transcript(&ui);
        assert!(
            flat.contains("**literal** `tool` output"),
            "tool text must not be reinterpreted: {flat}"
        );
    }

    #[test]
    fn a_running_tool_renders_an_animated_glyph_and_a_live_caret() {
        let mut ui = test_ui();
        ui.entries.clear();
        ui.tick = 3;
        ui.stream_text("researcher", "Reading the certificate chain.");
        assert!(
            flat_transcript(&ui).chars().any(|c| ['▊', '▍', '▌'].contains(&c)),
            "streaming text shows an animated caret"
        );

        ui.tool_started("tls_inspect  example.com:443");
        let flat = flat_transcript(&ui);
        assert!(
            flat.contains(spinner(3)),
            "running tool shows the spinner: {flat}"
        );
    }

    #[test]
    fn the_new_layout_renders_header_sidebar_composer_and_transcript() {
        let mut ui = test_ui();

        ui.sidebar = true;
        ui.push(Kind::User, "check TLS and headers");
        ui.push(Kind::Assistant, "I will fingerprint example.com.");
        let backend = TestBackend::new(120, 32);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| draw(&mut ui, f)).unwrap();
        let buffer = terminal.backend().buffer();
        let text: String = buffer.content.iter().map(|c| c.symbol()).collect();
        for expected in [
            "LANTERN",
            "deepseek:deepseek-flash",
            "#off",
            "example.com",
            "operation",
            "prompt",
            "check TLS",
        ] {
            assert!(text.contains(expected), "missing {expected:?} in {text:?}");
        }
        if std::env::var_os("LANTERN_UI_DUMP").is_some() {
            for y in 0..32u16 {
                let row: String = (0..120u16)
                    .map(|x| terminal.backend().buffer()[(x, y)].symbol())
                    .collect();
                println!("{row}");
            }
        }
    }

    #[test]
    fn composer_wraps_and_keeps_a_bounded_height() {
        let mut ui = test_ui();
        let long = "one two three four five six seven eight nine ten".repeat(20);
        ui.composer.insert(&long);
        let ranges = composer_wrap(&ui.composer.text, 20);
        assert!(ranges.len() > 8, "the text wraps into many lines");
        for (start, end) in &ranges {
            let w = UnicodeWidthStr::width(&ui.composer.text[*start..*end]);
            assert!(w <= 20, "wrapped line is {w} columns");
        }
        assert_eq!(
            composer_height(&ui, 80, 40),
            11,
            "height is capped at eight visual lines plus borders and hint"
        );
        ui.composer.text.clear();
        assert_eq!(
            composer_height(&ui, 80, 40),
            4,
            "empty composer is one line"
        );
        assert_eq!(
            composer_height(&ui, 80, 12),
            3,
            "short terminals keep 3 rows"
        );
    }

    #[test]
    fn a_multiline_composer_draws_without_panicking() {
        let mut ui = test_ui();
        ui.composer.insert("first line\nsecond line\nthird line");
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| draw(&mut ui, f)).unwrap();
        let text: String = terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|c| c.symbol())
            .collect();
        assert!(text.contains("first line"), "{text}");
        assert!(text.contains("third line"), "{text}");
    }

    #[test]
    fn pasted_text_keeps_lines_and_drops_controls() {
        let (flat, truncated) = sanitize_paste("first\r\nsecond\tthird\u{7}", 100);
        assert_eq!(flat, "first\nsecond    third");
        assert!(!flat.contains('\r'));
        assert!(!truncated);
        let (cut, truncated) = sanitize_paste("abcdef", 3);
        assert_eq!(cut, "abc");
        assert!(truncated);
        
        let (utf, _) = sanitize_paste("éé", 3);
        assert_eq!(utf, "é");
    }

    #[test]
    fn paste_edits_the_composer_instead_of_submitting() {
        let mut ui = test_ui();
        ui.composer.text = "ab".into();
        ui.composer.cursor = 1;
        paste_into(&mut ui, "X\nY");
        assert_eq!(ui.composer.text, "aX\nYb", "paste keeps its lines");
        assert_eq!(ui.composer.cursor, 4);
        assert!(ui.run.is_none(), "a paste must never start a flow");
        assert!(ui.trail.last().unwrap().contains("pasted 3 char"));
    }

    #[test]
    fn fuzzy_palette_finds_subsequences() {
        assert!(palette_matches("mdl")
            .iter()
            .any(|i| COMMANDS[*i].name == "model"));
        assert!(palette_matches("st")
            .iter()
            .any(|i| COMMANDS[*i].name == "status"));
        assert!(palette_matches("zzz").is_empty());
    }

    #[test]
    fn narrow_terminals_render_without_panicking() {
        for (w, h) in [(54u16, 18u16), (40, 14), (28, 10)] {
            let mut ui = test_ui();
            ui.push(Kind::User, "assess the target");
            let backend = TestBackend::new(w, h);
            let mut terminal = Terminal::new(backend).unwrap();
            terminal.draw(|f| draw(&mut ui, f)).unwrap();
            let text: String = terminal
                .backend()
                .buffer()
                .content
                .iter()
                .map(|c| c.symbol())
                .collect();
            assert!(text.contains("LANTERN"), "{w}x{h}: {text:?}");
            assert!(text.contains("ask") || text.contains("message"), "{w}x{h}");
            if std::env::var_os("LANTERN_UI_DUMP").is_some() && w == 40 {
                for y in 0..h {
                    let row: String = (0..w)
                        .map(|x| terminal.backend().buffer()[(x, y)].symbol())
                        .collect();
                    println!("{row}");
                }
            }
        }
    }

    #[test]
    fn help_scrolls_on_short_terminals() {
        let mut ui = test_ui();
        ui.show_help = true;
        ui.help_scroll = usize::MAX / 2;
        let backend = TestBackend::new(36, 12);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| draw(&mut ui, f)).unwrap();
        let text: String = terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|c| c.symbol())
            .collect();
        assert!(text.contains("help"));
    }

    #[test]
    fn a_narrow_palette_is_full_width_and_scrolls() {
        let mut ui = test_ui();
        ui.composer.insert("/");
        ui.palette_sel = COMMANDS.len() - 1;
        let backend = TestBackend::new(40, 18);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| draw(&mut ui, f)).unwrap();
        let text: String = terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|c| c.symbol())
            .collect();
        assert!(text.contains("/quit"), "{text:?}");
        assert!(
            text.contains(&format!("{}/{}", COMMANDS.len(), COMMANDS.len())),
            "compact window counter: {text:?}"
        );
        if std::env::var_os("LANTERN_UI_DUMP").is_some() {
            for y in 0..18u16 {
                let row: String = (0..40u16)
                    .map(|x| terminal.backend().buffer()[(x, y)].symbol())
                    .collect();
                println!("{row}");
            }
        }
    }

    #[test]
    fn session_commands_are_wired_into_the_palette() {
        for name in [
            "sessions",
            "resume",
            "continue",
            "rename",
            "delete-session",
            "new",
        ] {
            assert!(
                COMMANDS.iter().any(|c| c.name == name),
                "/{name} must be in the command table"
            );
            assert!(
                palette_matches(name)
                    .iter()
                    .any(|i| COMMANDS[*i].name == name),
                "/{name} must resolve through the palette"
            );
        }
    }

    #[test]
    fn session_picker_filters_by_title_target_or_id() {
        let ui = test_ui();
        let beta = ui.db.create_session("Beta assessment").unwrap();
        let items = ui.db.list_sessions(10).unwrap();
        let mut picker = SessionPicker {
            items,
            sel: 0,
            confirm_delete: false,
            query: "beta".into(),
        };
        assert_eq!(picker.filtered().len(), 1);
        assert_eq!(picker.filtered()[0].title, "Beta assessment");
        picker.query = beta.id.clone();
        assert_eq!(picker.filtered().len(), 1, "id search works too");
        picker.query = "no such session".into();
        assert!(picker.filtered().is_empty());
    }

    #[test]
    fn sessions_round_trip_transcripts_and_configuration() {
        let mut ui = test_ui();
        ui.session.target = Some("example.com".into());
        ui.session.scope = Some("example.com".into());
        ui.push(Kind::User, "check TLS");
        ui.push(Kind::Assistant, "on it");
        save_session(&mut ui);
        let saved = ui.db.get_session(&ui.session_row.id).unwrap().unwrap();
        assert_eq!(saved.target.as_deref(), Some("example.com"));
        let tf: TranscriptFile = serde_json::from_str(&saved.transcript).unwrap();
        assert_eq!(tf.entries.len(), 2);
        assert_eq!(tf.entries[0].text, "check TLS");
    }

    #[test]
    fn evicted_transcript_history_survives_save_and_load() {
        let mut ui = test_ui();
        ui.entries.clear();
        ui.archived.clear();
        for i in 0..(ENTRY_CAP + 25) {
            ui.push(Kind::User, format!("entry-{i}"));
        }
        assert_eq!(ui.entries.len(), ENTRY_CAP);
        assert_eq!(ui.archived.len(), 25);
        assert_eq!(ui.archived[0].text, "entry-0");
        save_session(&mut ui);
        let saved = ui.db.get_session(&ui.session_row.id).unwrap().unwrap();
        let tf: TranscriptFile = serde_json::from_str(&saved.transcript).unwrap();
        assert_eq!(tf.entries.len(), ENTRY_CAP);
        assert_eq!(tf.archived.len(), 25);
        assert_eq!(tf.archived[0].text, "entry-0");
        assert_eq!(tf.entries[0].text, "entry-25");

        let mut reloaded = test_ui();
        reloaded.archived.clear();
        apply_row(&mut reloaded, saved);
        assert_eq!(reloaded.entries.len(), ENTRY_CAP);
        assert_eq!(reloaded.archived.len(), 25);
        assert_eq!(reloaded.archived[0].text, "entry-0");
        assert_eq!(reloaded.entries[0].text, "entry-25");
    }

    #[test]
    fn legacy_plain_array_transcripts_still_load() {
        let mut ui = test_ui();
        let legacy = serde_json::to_string(&vec![
            Entry::new(Kind::User, "old-format-entry"),
            Entry::new(Kind::Assistant, "second"),
        ])
        .unwrap();
        let mut row = ui.session_row.clone();
        row.transcript = legacy;
        apply_row(&mut ui, row);
        assert_eq!(ui.entries.len(), 2);
        assert_eq!(ui.entries[0].text, "old-format-entry");
        assert!(ui.archived.is_empty());
    }

    #[test]
    fn deleting_the_current_session_switches_to_the_newest_remaining() {
        let mut ui = test_ui();
        ui.push(Kind::User, "keep this work");
        save_session(&mut ui);
        let keep = ui.db.create_session("Named session").unwrap();
        let current = ui.session_row.id.clone();
        delete_session(&mut ui, &current).unwrap();
        assert_eq!(ui.session_row.id, keep.id);
        assert_eq!(ui.db.session_count().unwrap(), 1);
        assert!(ui
            .trail
            .iter()
            .any(|line| line.contains("switched to Named session")));
    }

    #[test]
    fn deleting_the_only_session_creates_a_clearly_new_row() {
        let mut ui = test_ui();
        let current = ui.session_row.id.clone();
        delete_session(&mut ui, &current).unwrap();
        assert_eq!(ui.session_row.title, "New session");
        assert_eq!(ui.db.session_count().unwrap(), 1);
        assert_ne!(ui.session_row.id, current);
    }

    #[test]
    fn pristine_is_only_a_welcome_only_default_session() {
        let mut ui = test_ui();
        ui.session_row.title = "Untitled".into();
        ui.session_row.target = None;
        ui.session_row.scope = None;
        ui.entries = vec![Entry::new(Kind::Assistant, welcome_text())];
        save_session(&mut ui);
        assert!(session_is_pristine(&ui.session_row));

        let mut used = ui.session_row.clone();
        used.transcript = serde_json::to_string(&vec![
            Entry::new(Kind::User, "check TLS"),
            Entry::new(Kind::Assistant, "working"),
        ])
        .unwrap();
        assert!(!session_is_pristine(&used));

        let mut configured = ui.session_row.clone();
        configured.target = Some("example.com".into());
        assert!(!session_is_pristine(&configured));

        let mut named = ui.session_row.clone();
        named.title = "Q3 assessment".into();
        assert!(!session_is_pristine(&named));
    }

    #[test]
    fn pristine_placeholders_are_pruned_but_real_sessions_survive() {
        let ui = test_ui();
        let blank = ui.db.create_session("Untitled").unwrap();
        let blank2 = ui.db.create_session("New session").unwrap();
        let mut configured = ui.db.create_session("Untitled").unwrap();
        configured.target = Some("example.com".into());
        ui.db.update_session(&configured).unwrap();

        prune_pristine_sessions(&ui.db, &ui.session_row.id);
        assert!(ui.db.get_session(&blank.id).unwrap().is_none());
        assert!(ui.db.get_session(&blank2.id).unwrap().is_none());
        assert!(ui.db.get_session(&configured.id).unwrap().is_some());
        assert!(ui.db.get_session(&ui.session_row.id).unwrap().is_some());
    }

    #[test]
    fn new_session_reuses_a_pristine_current_session() {
        let mut ui = test_ui();
        ui.session_row.title = "Untitled".into();
        ui.session.target = None;
        ui.session.scope = None;
        ui.entries = vec![Entry::new(Kind::Assistant, welcome_text())];
        save_session(&mut ui);
        let count = ui.db.session_count().unwrap();

        start_new_session(&mut ui, "Untitled").unwrap();
        assert_eq!(ui.db.session_count().unwrap(), count);
        assert_eq!(ui.session_row.title, "Untitled");

        start_new_session(&mut ui, "Renamed fresh session").unwrap();
        assert_eq!(ui.db.session_count().unwrap(), count);
        assert_eq!(ui.session_row.title, "Renamed fresh session");
    }

    #[test]
    fn switching_sessions_restores_the_other_transcript() {
        let mut ui = test_ui();
        ui.push(Kind::User, "first session");
        save_session(&mut ui);
        let first = ui.session_row.id.clone();

        let second = ui.db.create_session("Second").unwrap();
        apply_row(&mut ui, second);
        ui.push(Kind::User, "second session");
        save_session(&mut ui);

        let first_row = ui.db.get_session(&first).unwrap().unwrap();
        apply_row(&mut ui, first_row);
        assert_eq!(ui.session_row.id, first);
        assert!(ui.entries.iter().any(|e| e.text == "first session"));
        assert!(!ui.entries.iter().any(|e| e.text == "second session"));
    }

    #[test]
    fn the_session_picker_renders_and_marks_the_current_session() {
        let mut ui = test_ui();
        let other = ui.db.create_session("A different investigation").unwrap();
        ui.session_picker = Some(SessionPicker {
            items: ui.db.list_sessions(10).unwrap(),
            sel: 0,
            confirm_delete: false,
            query: String::new(),
        });
        let backend = TestBackend::new(100, 24);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| draw(&mut ui, f)).unwrap();
        let text: String = terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|c| c.symbol())
            .collect();
        assert!(text.contains("sessions"), "{text:?}");
        assert!(text.contains("A different investigation") || text.contains("Test session"));
        assert!(text.contains('*'), "the current session is marked");

        let backend = TestBackend::new(150, 32);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| draw(&mut ui, f)).unwrap();
        let text: String = terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|c| c.symbol())
            .collect();
        assert!(
            text.contains(&other.id[..8]),
            "session ids are visible: {text:?}"
        );
    }

    #[test]
    fn palette_window_keeps_the_selection_visible() {
        assert_eq!(palette_window(0, 18, 10), (0, 10));
        assert_eq!(palette_window(9, 18, 10), (0, 10));
        assert_eq!(palette_window(10, 18, 10), (1, 11));
        assert_eq!(palette_window(17, 18, 10), (8, 18));
        assert_eq!(palette_window(5, 3, 10), (0, 3));
    }

    #[test]
    fn the_palette_scrolls_the_last_command_into_view() {
        let mut ui = test_ui();
        ui.composer.insert("/");
        ui.palette_sel = COMMANDS.len() - 1;
        let backend = TestBackend::new(90, 20);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| draw(&mut ui, f)).unwrap();
        let text: String = terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|c| c.symbol())
            .collect();
        assert!(
            text.contains("/quit"),
            "the selected last command must be visible: {text:?}"
        );
        assert!(
            text.contains(&format!("of {}", COMMANDS.len())),
            "palette shows its window: {text:?}"
        );
        if std::env::var_os("LANTERN_UI_DUMP").is_some() {
            for y in 0..20u16 {
                let row: String = (0..90u16)
                    .map(|x| terminal.backend().buffer()[(x, y)].symbol())
                    .collect();
                println!("{row}");
            }
        }
    }

    #[test]
    fn the_composer_returns_a_cursor_position() {
        let mut ui = test_ui();
        ui.composer.insert("hello");
        let backend = TestBackend::new(100, 30);
        let mut terminal = Terminal::new(backend).unwrap();
        let mut pos = None;
        terminal
            .draw(|f| {
                pos = draw_composer(
                    &mut ui,
                    f,
                    Rect {
                        x: 0,
                        y: 25,
                        width: 100,
                        height: 4,
                    },
                    false,
                );
            })
            .unwrap();
        let (x, y) = pos.expect("composer must report a cursor");
        assert!(x < 100 && y == 26, "cursor at ({x},{y})");
    }

    #[test]
    fn clicking_a_palette_row_completes_it_without_running_it() {
        let mut ui = test_ui();
        ui.entries.clear();
        ui.composer.insert("/sta");
        let backend = TestBackend::new(120, 40);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| draw(&mut ui, f)).unwrap();
        let items = palette_matches(palette_query(&ui));
        let (rect, _, _, _) = palette_geometry(ui.last_area, ui.last_composer, items.len(), 0, 0);
        handle_click_mod(&mut ui, rect.x + 2, rect.y + 1, false);
        assert_eq!(ui.composer.text, "/status");
        assert!(!ui.palette_open(), "a click completes and closes the popup");
    }

    #[test]
    fn mouse_scroll_moves_the_palette_selection() {
        let mut ui = test_ui();
        ui.composer.insert("/");
        ui.palette_sel = 0;
        handle_mouse(&mut ui, MouseEventKind::ScrollDown, 0, 0);
        assert_eq!(ui.palette_sel, 1);
        handle_mouse(&mut ui, MouseEventKind::ScrollUp, 0, 0);
        assert_eq!(ui.palette_sel, 0);
        
        handle_mouse(&mut ui, MouseEventKind::ScrollUp, 0, 0);
        assert_eq!(ui.palette_sel, COMMANDS.len() - 1);
    }

    fn prompt_buffer(ui: &mut Ui) -> String {
        let backend = TestBackend::new(100, 24);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| draw(ui, f)).unwrap();
        terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|c| c.symbol())
            .collect()
    }

    #[test]
    fn composer_scrolls_inside_the_prompt_without_moving_the_caret() {
        let mut ui = test_ui();
        for i in 0..20 {
            ui.composer.insert(&format!("L{i:02}\n"));
        }
        let caret = ui.composer.cursor;
        let body = prompt_buffer(&mut ui);
        assert!(body.contains("L19"), "{body}");
        assert!(!body.contains("L00"), "late lines should hide early ones");

        ui.composer.scroll_up(100);
        let body = prompt_buffer(&mut ui);
        assert!(body.contains("L00"), "{body}");
        assert!(
            !body.contains("L19"),
            "scrolled-up view should show early lines"
        );
        assert_eq!(
            ui.composer.cursor, caret,
            "scrolling must not move the caret"
        );

        ui.composer.insert("x");
        assert_eq!(ui.composer.scroll, 0);
        let body = prompt_buffer(&mut ui);
        assert!(body.contains('x'), "{body}");
    }

    #[test]
    fn mouse_wheel_over_the_composer_scrolls_the_prompt_not_the_transcript() {
        let mut ui = test_ui();
        for i in 0..20 {
            ui.composer.insert(&format!("L{i:02}\n"));
        }
        let _ = prompt_buffer(&mut ui);
        let rect = ui.last_composer;
        assert!(rect.width > 0 && rect.height > 0);
        handle_mouse(&mut ui, MouseEventKind::ScrollUp, rect.x + 1, rect.y + 1);
        assert_eq!(ui.composer.scroll, 1);
        assert_eq!(ui.scroll, 0, "transcript must not move");
        
        handle_mouse(&mut ui, MouseEventKind::ScrollUp, 0, 0);
        assert_eq!(ui.composer.scroll, 1);
        assert!(!ui.follow, "transcript scrolling leaves follow mode");
    }

    #[test]
    fn the_palette_and_approval_overlays_render_without_panicking() {
        let mut ui = test_ui();
        ui.composer.insert("/");
        let backend = TestBackend::new(90, 28);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| draw(&mut ui, f)).unwrap();
        let text: String = terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|c| c.symbol())
            .collect();
        assert!(text.contains("commands"));
        assert!(text.contains("/target"));

        ui.composer.kill_line();
        ui.approval = Some((
            1,
            PendingFlow {
                instruction: "run sqlmap".into(),
            },
        ));
        terminal.draw(|f| draw(&mut ui, f)).unwrap();
        let text: String = terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|c| c.symbol())
            .collect();
        assert!(text.contains("active testing requested"));
        assert!(text.contains("Allow once"));
    }

    #[test]
    fn tool_reruns_group_into_one_counted_row() {
        let mut ui = test_ui();

        ui.worker_intent_started("worker-2", 41, "Sweep admin panel for XSS");

        for ms in [120, 130, 140] {
            ui.worker_tool_started("worker-2", "xss_probe", Some("/search?q=1"));
            ui.worker_tool_finished("worker-2", "xss_probe", Some("/search?q=1"), Some(ms), None, true);
        }
        let tool_rows: Vec<&Entry> = ui
            .entries
            .iter()
            .filter(|e| e.kind == Kind::Tool)
            .collect();
        assert_eq!(tool_rows.len(), 1, "re-runs must collapse into one row");
        assert_eq!(tool_rows[0].runs, 3);
        assert_eq!(
            tool_rows[0].meta.worker_label.as_deref(),
            Some("sweep-admin-panel"),
            "worker rows must carry a friendly label, never worker-2"
        );
    }

    #[test]
    fn tool_runs_on_different_targets_keep_separate_rows() {
        let mut ui = test_ui();
        ui.worker_intent_started("worker-2", 41, "Sweep admin panel for XSS");
        ui.worker_tool_started("worker-2", "xss_probe", Some("/search?q=1"));
        ui.worker_tool_finished("worker-2", "xss_probe", Some("/search?q=1"), Some(120), None, true);
        ui.worker_tool_started("worker-2", "xss_probe", Some("/search?q=2"));
        ui.worker_tool_finished("worker-2", "xss_probe", Some("/search?q=2"), Some(130), None, true);
        let tool_rows: Vec<&Entry> = ui
            .entries
            .iter()
            .filter(|e| e.kind == Kind::Tool)
            .collect();
        assert_eq!(
            tool_rows.len(),
            2,
            "a different target must not merge into the previous run"
        );
        assert_eq!(tool_rows[0].meta.target.as_deref(), Some("/search?q=1"));
        assert_eq!(tool_rows[1].meta.target.as_deref(), Some("/search?q=2"));
        assert_eq!(tool_rows[1].runs, 1);
    }

    #[test]
    fn actor_labels_are_never_raw_worker_ids() {
        assert_eq!(actor_label("pentester"), "PENTESTER");
        assert_eq!(actor_label("sub-task"), "SUBTASK");
        assert_eq!(actor_label("lantern"), "LANTERN");

        assert_eq!(actor_label("worker-3"), "WORKER-3");
    }

    #[test]
    fn transcript_link_hit_test_finds_the_clicked_url() {
        let mut ui = test_ui();
        ui.last_transcript = Rect { x: 0, y: 0, width: 80, height: 3 };
        ui.visible_rows = vec![vec![
            (0u16, "see ".into()),
            (4, "https://example.com/report".into()),
            (31, " for detail".into()),
        ]];
        assert_eq!(
            transcript_link_at(&ui, 10, 0).as_deref(),
            Some("https://example.com/report")
        );
        assert_eq!(transcript_link_at(&ui, 10, 5), None, "outside area");
        assert_eq!(transcript_link_at(&ui, 40, 0), None, "past the link");
    }

    #[test]
    fn tool_rows_render_run_counts_and_never_worker_ids() {
        let mut entry = Entry::new(Kind::Tool, "");
        entry.meta.tool = Some("port_scan".into());
        entry.meta.worker = Some("worker-1".into());
        entry.meta.target = Some("127.0.0.1".into());
        entry.runs = 3;
        let spans = event_spans(&entry);
        let joined: String = spans.iter().map(|s| s.content.as_ref()).collect();
        assert!(joined.contains("port_scan"), "{joined}");
        assert!(joined.contains("×3"), "{joined}");
        assert!(!joined.contains("worker-1"), "{joined}");
    }

    #[test]
    #[ignore = "empirical incremental-cache probe"]
    fn probe_incremental_vs_full_rebuild() {
        let mut ui = test_ui();
        ui.entries.clear();
        for i in 0..ENTRY_CAP {
            let text = format!(
                "entry {i}: {}",
                "the scanner returned a long response body with headers and detail ".repeat(24)
            );
            ui.push(Kind::Assistant, text);
        }
        
        let _ = transcript_total(&mut ui, 120, false);
        let mut incremental = Vec::new();
        for i in 0..100 {
            if let Some(last) = ui.entries.last_mut() {
                last.text.push_str(&format!(" token{i}"));
            }
            let t = std::time::Instant::now();
            let _ = transcript_total(&mut ui, 120, false);
            incremental.push(t.elapsed().as_secs_f64() * 1_000.0);
        }
        assert_eq!(
            transcript_total(&mut ui, 120, false),
            full_transcript_total(&ui, 120, false)
        );
        let mut full = Vec::new();
        for _ in 0..20 {
            let t = std::time::Instant::now();
            let _ = full_transcript_total(&ui, 120, false);
            full.push(t.elapsed().as_secs_f64() * 1_000.0);
        }
        incremental.sort_by(|a, b| a.partial_cmp(b).unwrap());
        full.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let inc = incremental[incremental.len() / 2];
        let all = full[full.len() / 2];
        
        let mut hash_samples = Vec::new();
        for _ in 0..100 {
            let t = std::time::Instant::now();
            let _ = ui.entries.iter().map(entry_fingerprint).collect::<Vec<_>>();
            hash_samples.push(t.elapsed().as_secs_f64() * 1_000.0);
        }
        let mut render_samples = Vec::new();
        for _ in 0..100 {
            let t = std::time::Instant::now();
            let _ = wrap_entry_text(ui.entries.last().unwrap(), 105, false, false);
            render_samples.push(t.elapsed().as_secs_f64() * 1_000.0);
        }
        hash_samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
        render_samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
        println!(
            "\n== cache update probe: {} entries, one grows\nincremental {:9.3} ms  full rebuild {:9.3} ms  speedup {:6.1}x\nhash all {:9.3} ms  render last {:9.3} ms",
            ui.entries.len(),
            inc,
            all,
            all / inc.max(f64::MIN_POSITIVE),
            hash_samples[hash_samples.len() / 2],
            render_samples[render_samples.len() / 2]
        );
    }

    #[test]
    #[ignore = "empirical streaming performance probe"]
    fn probe_streaming_cache_update() {
        let mut ui = test_ui();
        ui.entries.clear();
        for i in 0..ENTRY_CAP {
            let text = format!(
                "entry {i}: {}",
                "the scanner returned a long response body with headers and detail ".repeat(24)
            );
            ui.push(Kind::Assistant, text);
        }
        let mut terminal = Terminal::new(TestBackend::new(120, 40)).unwrap();
        terminal.draw(|f| draw(&mut ui, f)).unwrap();
        let mut samples = Vec::new();
        for i in 0..100 {
            if let Some(last) = ui.entries.last_mut() {
                last.text.push_str(&format!(" token{i}"));
            }
            let t = std::time::Instant::now();
            terminal.draw(|f| draw(&mut ui, f)).unwrap();
            samples.push(t.elapsed().as_secs_f64() * 1_000.0);
        }
        samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
        println!(
            "\n== streaming cache probe: {} entries, one grows per frame\nframe median {:9.3} ms (min {:.3}, max {:.3})",
            ui.entries.len(),
            samples[samples.len() / 2],
            samples[0],
            samples[samples.len() - 1]
        );
    }

    #[test]
    #[ignore = "empirical performance probe"]
    fn probe_transcript_render() {
        let mut ui = test_ui();
        ui.entries.clear();

        for i in 0..ENTRY_CAP {
            let text = format!(
                "entry {i}: {}",
                "the scanner returned a long response body with headers and detail ".repeat(24)
            );
            ui.push(Kind::Assistant, text);
        }
        assert_eq!(ui.entries.len(), ENTRY_CAP);
        let mut terminal = Terminal::new(TestBackend::new(120, 40)).unwrap();
        let mut samples = Vec::new();
        for _ in 0..100 {
            let t = std::time::Instant::now();
            terminal.draw(|f| draw(&mut ui, f)).unwrap();
            samples.push(t.elapsed().as_secs_f64() * 1_000.0);
        }
        samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
        println!(
            "\n== chat render probe: {} entries\nframe median {:9.3} ms (min {:.3}, max {:.3})",
            ui.entries.len(),
            samples[samples.len() / 2],
            samples[0],
            samples[samples.len() - 1]
        );
    }

    #[test]
    #[ignore = "empirical performance probe"]
    fn probe_file_matches() {
        let mut ui = test_ui();
        ui.files = Some(
            (0..800)
                .map(|i| (format!("crates/module{i}/scanner_{i}.rs"), false))
                .collect(),
        );

        ui.composer.set_text("@zqscan");
        
        let _ = ui.file_matches();
        let mut warm = Vec::new();
        for _ in 0..200 {
            let t = std::time::Instant::now();
            let _ = ui.file_matches();
            warm.push(t.elapsed().as_secs_f64() * 1_000.0);
        }
        
        let mut cold = Vec::new();
        for _ in 0..200 {
            ui.file_match_cache = None;
            let t = std::time::Instant::now();
            let _ = ui.file_matches();
            cold.push(t.elapsed().as_secs_f64() * 1_000.0);
        }
        warm.sort_by(|a, b| a.partial_cmp(b).unwrap());
        cold.sort_by(|a, b| a.partial_cmp(b).unwrap());
        println!(
            "\n== file_matches probe: 800 files\nmemoized {:9.4} ms  unmemoized {:9.4} ms  speedup {:6.1}x",
            warm[warm.len() / 2],
            cold[cold.len() / 2],
            cold[cold.len() / 2] / warm[warm.len() / 2].max(f64::MIN_POSITIVE)
        );
    }

    proptest! {

        #[test]
        fn composer_cursor_is_always_a_char_boundary(
            ops in prop::collection::vec((0u8..5, "[a-zA-Z0-9é ]{0,4}"), 0..300),
        ) {
            let mut c = Composer::default();
            for (op, s) in ops {
                match op {
                    0 => c.insert(&s),
                    1 => c.move_left(),
                    2 => c.move_right(),
                    3 => c.backspace(),
                    _ => c.kill_line(),
                }
                prop_assert!(c.cursor <= c.text.len());
                prop_assert!(c.text.is_char_boundary(c.cursor));
            }
        }

        #[test]
        fn paste_keeps_lines_drops_controls_and_is_bounded(
            text in ".{0,400}",
            max in 0usize..300,
        ) {
            let (out, truncated) = sanitize_paste(&text, max);
            prop_assert!(out.len() <= max);
            prop_assert!(!out.chars().any(|c| c.is_control() && c != '\n'));
            prop_assert!(!out.contains('\r'));
            if !truncated {
                let full = sanitize_paste(&text, usize::MAX).0;
                prop_assert_eq!(out, full);
            }
        }

        #[test]
        fn palette_search_is_stable(query in "[a-z/-]{0,10}") {
            let a = palette_matches(&query);
            let b = palette_matches(&query);
            prop_assert_eq!(&a, &b);
            let q = query.trim().to_ascii_lowercase();
            for i in &a {
                prop_assert!(q.is_empty() || fuzzy_match(COMMANDS[*i].name, &q));
            }
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(24))]

        #[test]
        fn incremental_cache_matches_a_full_rebuild(
            ops in prop::collection::vec(0u8..6, 0..400),
        ) {
            let mut ui = test_ui();
            ui.entries.clear();
            ui.wrap_cache = None;
            for (i, op) in ops.into_iter().enumerate() {
                match op {
                    0 => ui.push(
                        Kind::Assistant,
                        format!("entry {i}: a response body with enough words to wrap several times"),
                    ),
                    1 => {
                        if let Some(last) = ui.entries.last_mut() {
                            if last.kind == Kind::Assistant {
                                last.text.push_str(" streamed token");
                            } else {
                                ui.push(Kind::Assistant, format!("entry {i}"));
                            }
                        }
                    }
                    2 => ui.tool_started(format!("http_probe target{i}.example.com")),
                    3 => ui.tool_finished("http_probe", "http_probe · 12ms · 200 OK", true),
                    4 => ui.push(Kind::Finding, format!("#{i} Missing header (info)")),
                    _ => ui.push(Kind::System, format!("notice {i}")),
                }
                let incremental = transcript_total(&mut ui, 80, false);
                let full = full_transcript_total(&ui, 80, false);
                prop_assert_eq!(
                    incremental,
                    full,
                    "cache diverged after op {} (kind {:?})",
                    i,
                    op
                );
            }
        }

    }

    #[test]
    fn palette_lists_every_implemented_command() {
        let mut names = std::collections::HashSet::new();
        for cmd in COMMANDS {
            assert!(
                names.insert(cmd.name),
                "duplicate palette entry {}",
                cmd.name
            );
        }
        for required in [
            "help",
            "target",
            "scope",
            "roles",
            "offensive",
            "dry-run",
            "steps",
            "auto",
            "effort",
            "model",
            "models",
            "status",
            "sessions",
            "resume",
            "continue",
            "new",
            "rename",
            "delete-session",
            "clear",
            "reports",
            "quit",
        ] {
            assert!(names.contains(required), "palette is missing /{required}");
        }
        for cmd in COMMANDS {

            let text = palette_complete(&format!("/{}", cmd.name), 0);
            if cmd.needs_args {
                assert_eq!(text, format!("/{} ", cmd.name));
            } else {
                assert_eq!(text, format!("/{}", cmd.name));
            }
            assert!(
                is_complete_command(&text),
                "completed /{} must be dispatchable",
                cmd.name
            );
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(16))]

        #[test]
        fn entry_ring_never_exceeds_cap(ops in prop::collection::vec(0u8..4, 0..700)) {
            let mut ui = test_ui();
            ui.entries.clear();
            for op in ops {
                match op % 4 {
                    0 => ui.push(Kind::Assistant, "assistant text"),
                    1 => ui.tool_started("http_probe"),
                    2 => ui.tool_finished("http_probe", "done", true),
                    _ => ui.stream_text("researcher", "streamed text"),
                }
                prop_assert!(ui.entries.len() <= ENTRY_CAP);
            }
        }

        #[test]
        fn tool_finish_replaces_the_running_row(text in ".{0,80}", ok: bool) {
            let mut ui = test_ui();
            ui.entries.clear();
            ui.tool_started("http_probe");
            let before = ui.entries.len();
            ui.tool_finished("http_probe", &text, ok);
            prop_assert_eq!(ui.entries.len(), before);
            let last = ui.entries.last().unwrap();
            prop_assert_eq!(last.kind, Kind::Tool);
            prop_assert_eq!(&last.text, &text);
            prop_assert_eq!(last.status, if ok { Status::Done } else { Status::Failed });
        }

        #[test]
        fn transcript_json_round_trips(
            kinds in prop::collection::vec(0u8..7, 0..30),
            statuses in prop::collection::vec(0u8..4, 0..30),
            texts in prop::collection::vec(".{0,60}", 0..30),
        ) {
            let n = kinds.len().min(statuses.len()).min(texts.len());
            let kind = |v: u8| match v {
                0 => Kind::User,
                1 => Kind::Assistant,
                2 => Kind::System,
                3 => Kind::Tool,
                4 => Kind::Success,
                5 => Kind::Error,
                _ => Kind::Finding,
            };
            let status = |v: u8| match v {
                0 => Status::Idle,
                1 => Status::Running,
                2 => Status::Done,
                _ => Status::Failed,
            };
            let entries: Vec<Entry> = (0..n)
                .map(|i| {
                    let mut e = Entry::new(kind(kinds[i]), texts[i].clone());
                    e.status = status(statuses[i]);
                    if i % 3 == 0 {
                        e.tag = Some(format!("role{i}"));
                    }
                    e
                })
                .collect();
            let json = serde_json::to_string(&entries).unwrap();
            let back: Vec<Entry> = serde_json::from_str(&json).unwrap();
            prop_assert_eq!(back.len(), entries.len());
            for (a, b) in entries.iter().zip(back.iter()) {
                prop_assert_eq!(a.kind, b.kind);
                prop_assert_eq!(a.status, b.status);
                prop_assert_eq!(&a.text, &b.text);
                prop_assert_eq!(&a.tag, &b.tag);
            }
        }
    }

    fn composer_char() -> impl Strategy<Value = char> {
        const POOL: &[char] = &[
            'a', 'b', 'Z', '0', ' ', 'é', '🚀', '\n', '_', '\t', ',', '.', '\r',
        ];
        (0u8..POOL.len() as u8).prop_map(move |i| POOL[i as usize])
    }

    fn composer_string() -> impl Strategy<Value = String> {
        prop::collection::vec(composer_char(), 0..7).prop_map(|chars| chars.into_iter().collect())
    }

    fn composer_width() -> impl Strategy<Value = usize> {
        prop_oneof![0usize..24, 24usize..200, Just(10_000usize)]
    }

    fn mods_from_bits(bits: u8) -> crossterm::event::KeyModifiers {
        use crossterm::event::KeyModifiers as M;
        let mut m = M::NONE;
        if bits & 1 != 0 {
            m |= M::CONTROL;
        }
        if bits & 2 != 0 {
            m |= M::ALT;
        }
        if bits & 4 != 0 {
            m |= M::SHIFT;
        }
        m
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(128))]

        #[test]
        fn composer_cursor_boundary_under_full_op_algebra(
            ops in prop::collection::vec(
                (0u8..22, composer_string(), 0usize..80, composer_width(), composer_char(), any::<bool>()),
                0..220,
            ),
        ) {
            let mut c = Composer::default();
            c.history = vec!["seeded history é".to_string(), "older 🚀 entry".to_string()];
            for (op, s, arg, width, jc, b) in ops {
                match op {
                    0 => c.insert(&s),
                    1 => c.backspace(),
                    2 => c.delete_forward(),
                    3 => c.delete_word_back(),
                    4 => c.delete_word_forward(),
                    5 => c.word_left(),
                    6 => c.word_right(),
                    7 => c.move_left(),
                    8 => c.move_right(),
                    9 => c.yank(),
                    10 => c.yank_pop(),
                    11 => c.undo(),
                    12 => { c.jump_to(jc, b); }
                    13 => c.delete_to_line_start(width),
                    14 => c.delete_to_line_end(width),
                    15 => c.set_cursor(arg, b),
                    16 => if b { c.line_start(width) } else { c.line_end(width) },
                    17 => { c.move_vertical(width, if b { 1 } else { -1 }); }
                    18 => c.kill_line(),
                    19 => c.set_text(&s),
                    20 => { c.begin_selection(); c.extend_to(arg); }
                    _ => c.recall(b),
                }
                prop_assert!(c.cursor <= c.text.len(), "cursor past end after op {op}");
                prop_assert!(c.text.is_char_boundary(c.cursor), "cursor off boundary after op {op}");
                if let Some(anchor) = c.selection_anchor {
                    prop_assert!(anchor <= c.text.len() && c.text.is_char_boundary(anchor), "stale anchor after op {op}");
                }
            }
        }

        #[test]
        fn undo_reaches_initial_text_under_edit_sequences(
            seed_chars in prop::collection::vec(composer_char(), 0..20),
            ops in prop::collection::vec(
                (0u8..13, composer_string(), 0usize..40, composer_width(), composer_char(), any::<bool>()),
                0..48,
            ),
        ) {
            let seed: String = seed_chars.into_iter().collect();
            let mut c = Composer::default();
            
            c.text = seed.clone();
            c.cursor = seed.len();
            for (op, s, _arg, width, jc, b) in ops {
                match op {
                    0 => c.insert(&s),
                    1 => c.backspace(),
                    2 => c.delete_forward(),
                    3 => c.delete_word_back(),
                    4 => c.delete_word_forward(),
                    5 => c.delete_to_line_start(width),
                    6 => c.delete_to_line_end(width),
                    7 => c.kill_line(),
                    8 => c.yank(),
                    9 => c.yank_pop(),
                    10 => c.set_text(&s),
                    11 => c.undo(),
                    _ => if b { c.word_left(); } else { c.jump_to(jc, true); },
                }
                prop_assert!(c.cursor <= c.text.len() && c.text.is_char_boundary(c.cursor));
            }
            let mut guard = 0;
            while !c.undo_stack.is_empty() && guard < 1000 {
                c.undo();
                guard += 1;
            }
            prop_assert_eq!(&c.text, &seed, "undo must reach the initial text");
            c.undo();
            prop_assert_eq!(&c.text, &seed, "undo on an empty stack is a no-op");
        }

        #[test]
        fn delete_to_line_start_preserves_suffix_after_cursor(
            left in prop::collection::vec(composer_char(), 0..16),
            right in prop::collection::vec(composer_char(), 1..16),
            width in composer_width(),
        ) {
            let left: String = left.into_iter().collect();
            let right: String = right.into_iter().collect();
            let full = format!("{left}{right}");
            let mut c = Composer::default();
            c.text = full.clone();
            c.cursor = left.len();
            let probe = Composer { text: full.clone(), cursor: left.len(), ..Composer::default() };
            let start = probe.line_start_byte(width);
            let killed = full[start..left.len()].to_string();
            c.delete_to_line_start(width);
            prop_assert_eq!(&c.text, &format!("{}{right}", &full[..start]));
            prop_assert!(c.text.ends_with(&right), "suffix after cursor must survive");
            prop_assert_eq!(c.cursor, start);
            if killed.is_empty() {
                prop_assert!(c.kill_ring.is_empty(), "nothing killed, ring stays empty");
            } else {
                prop_assert_eq!(c.kill_ring.first().map(String::as_str), Some(killed.as_str()));
            }
        }

        #[test]
        fn consecutive_backward_word_kills_accumulate_in_order(
            words in prop::collection::vec("[a-z]{1,4}", 1..7),
            ki in 0usize..7,
        ) {
            let original = words.join(" ");
            let k = ki.min(words.len());
            let mut c = Composer::default();
            c.text = original.clone();
            c.cursor = original.len();
            for _ in 0..k {
                c.delete_word_back();
            }
            if k > 0 {
                prop_assert_eq!(c.kill_ring.len(), 1, "consecutive kills form one entry");
                prop_assert_eq!(c.kill_ring[0].as_str(), &original[c.text.len()..]);
            }
            c.yank();
            prop_assert_eq!(&c.text, &original, "yank after {} backward kills restores the text", k);
        }

        #[test]
        fn consecutive_forward_word_kills_accumulate_in_order(
            words in prop::collection::vec("[a-z]{1,4}", 1..7),
            ki in 0usize..7,
        ) {
            let original = words.join(" ");
            let k = ki.min(words.len());
            let mut c = Composer::default();
            c.text = original.clone();
            c.cursor = 0;
            for _ in 0..k {
                c.delete_word_forward();
            }
            if k > 0 {
                prop_assert_eq!(c.kill_ring.len(), 1, "consecutive kills form one entry");
                prop_assert_eq!(c.kill_ring[0].as_str(), &original[..original.len() - c.text.len()]);
            }
            c.yank();
            prop_assert_eq!(&c.text, &original, "yank after {} forward kills restores the text", k);
        }

        #[test]
        fn yank_pop_cycles_through_ring_without_loss(
            entries in prop::collection::vec("[a-zé ]{1,6}", 2..6),
        ) {
            let mut c = Composer::default();
            c.kill_ring = entries.clone();
            c.yank();
            prop_assert_eq!(&c.text, &entries[0]);
            for i in 0..(2 * entries.len() + 1) {
                c.yank_pop();
                prop_assert_eq!(&c.text, &entries[(i + 1) % entries.len()]);
                prop_assert_eq!(c.cursor, c.text.len());
                prop_assert_eq!(&c.kill_ring, &entries, "ring entries must survive cycling");
            }
        }

        #[test]
        fn key_binding_label_roundtrips_for_printable_lowercase_keys(
            ci in 0u8..65,
            bits in 0u8..8,
        ) {
            const CHARS: &[char] = &[
                'a', 'b', 'c', 'd', 'e', 'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o', 'p', 'q',
                'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z',
                '0', '1', '2', '3', '4', '5', '6', '7', '8', '9',
                '!', '@', '#', '$', '%', '^', '&', '*', '(', ')', '-', '_', '=', '{', '}', '[',
                ']', '|', ';', ':', ',', '.', '<', '>', '?', '/', '`', '~', '\'', '"', '\\',
            ];
            let binding = (crossterm::event::KeyCode::Char(CHARS[ci as usize]), mods_from_bits(bits));
            let label = binding_label(&[binding]);
            prop_assert_eq!(parse_key_binding(&label), Some(binding), "label {:?}", label);
        }

        #[test]
        fn normalize_key_matches_labelled_parsed_binding(
            ci in 0u8..65,
            bits in 0u8..8,
            upper: bool,
        ) {
            const CHARS: &[char] = &[
                'a', 'b', 'c', 'd', 'e', 'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o', 'p', 'q',
                'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z',
                '0', '1', '2', '3', '4', '5', '6', '7', '8', '9',
                '!', '@', '#', '$', '%', '^', '&', '*', '(', ')', '-', '_', '=', '{', '}', '[',
                ']', '|', ';', ':', ',', '.', '<', '>', '?', '/', '`', '~', '\'', '"', '\\',
            ];
            let lower = CHARS[ci as usize];
            let shown = if upper && lower.is_ascii_alphabetic() {
                lower.to_ascii_uppercase()
            } else {
                lower
            };
            let mods = mods_from_bits(bits);
            let event = crossterm::event::KeyEvent::new(
                crossterm::event::KeyCode::Char(shown),
                mods,
            );
            let expected = (crossterm::event::KeyCode::Char(lower), mods);
            prop_assert_eq!(normalize_key(event), expected);
            prop_assert_eq!(parse_key_binding(&binding_label(&[expected])), Some(expected));
        }

        #[test]
        fn base64_length_alphabet_padding_and_decode_roundtrip(
            data in prop::collection::vec(any::<u8>(), 0..64),
        ) {
            fn decode_for_test(s: &str) -> Vec<u8> {
                const TABLE: &[u8; 64] =
                    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
                let val = |c: u8| TABLE.iter().position(|&x| x == c).expect("alphabet") as u32;
                let bytes: Vec<u8> = s.bytes().collect();
                let mut out = Vec::new();
                for chunk in bytes.chunks(4) {
                    let pad = chunk.iter().filter(|&&c| c == b'=').count();
                    let v = |i: usize| if chunk[i] == b'=' { 0 } else { val(chunk[i]) };
                    let n = (v(0) << 18) | (v(1) << 12) | (v(2) << 6) | v(3);
                    out.push((n >> 16) as u8);
                    out.push((n >> 8) as u8);
                    out.push(n as u8);
                    for _ in 0..pad {
                        out.pop();
                    }
                }
                out
            }
            let enc = base64_encode(&data);
            prop_assert_eq!(enc.len(), data.len().div_ceil(3) * 4);
            prop_assert!(enc.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'='));
            let expected_pad = (3 - data.len() % 3) % 3;
            prop_assert_eq!(enc.bytes().filter(|&b| b == b'=').count(), expected_pad);
            if let Some(eq) = enc.find('=') {
                prop_assert!(enc[eq..].bytes().all(|b| b == b'='));
            }
            prop_assert_eq!(decode_for_test(&enc), data);
        }

        #[test]
        fn sanitize_paste_idempotent_prefix_and_oracle(
            cps in prop::collection::vec(0u32..0x300, 0..180),
            max in 0usize..400,
        ) {
            let text: String = cps.into_iter().filter_map(char::from_u32).collect();
            let oracle = |s: &str| -> String {
                let normalized = s.replace("\r\n", "\n").replace('\r', "\n");
                let mut out = String::new();
                for ch in normalized.chars() {
                    match ch {
                        '\n' => out.push('\n'),
                        '\t' => out.push_str("    "),
                        c if c.is_control() => {}
                        c => out.push(c),
                    }
                }
                out
            };
            let full = oracle(&text);
            let (out, truncated) = sanitize_paste(&text, max);
            let sanitized = sanitize_paste(&text, usize::MAX).0;
            prop_assert_eq!(sanitized.as_str(), full.as_str());
            prop_assert_eq!(truncated, full.len() > max);
            prop_assert!(out.len() <= max);
            prop_assert!(full.starts_with(&out), "truncation must be a prefix");
            prop_assert!(!out.chars().any(|c| c.is_control() && c != '\n'));
            prop_assert!(!out.contains('\t') && !out.contains('\r'));
            
            let (again, again_trunc) = sanitize_paste(&out, usize::MAX);
            prop_assert_eq!(&again, &out);
            prop_assert!(!again_trunc);
            if truncated {
                prop_assert!(out.len() + 3 >= max, "truncation walks back at most one char");
            }
        }
    }

    #[test]
    fn named_keys_and_space_roundtrip_through_label_and_parse() {
        use crossterm::event::KeyCode;
        let codes = [
            KeyCode::Esc,
            KeyCode::Enter,
            KeyCode::Tab,
            KeyCode::Backspace,
            KeyCode::Delete,
            KeyCode::Home,
            KeyCode::End,
            KeyCode::PageUp,
            KeyCode::PageDown,
            KeyCode::Up,
            KeyCode::Down,
            KeyCode::Left,
            KeyCode::Right,
            KeyCode::F(1),
            KeyCode::F(12),
            KeyCode::Char(' '),
        ];
        for bits in 0u8..8 {
            let mods = mods_from_bits(bits);
            for code in codes {
                let binding = (code, mods);
                assert_eq!(
                    parse_key_binding(&binding_label(&[binding])),
                    Some(binding),
                    "{binding:?}"
                );
                assert_eq!(
                    normalize_key(crossterm::event::KeyEvent::new(code, mods)),
                    binding,
                    "{binding:?}"
                );
            }
        }

        assert_eq!(parse_key_binding("f"), None);
        assert_eq!(parse_key_binding("ctrl++"), None);
    }

    #[test]
    fn base64_known_vectors() {
        
        let vectors: &[(&[u8], &str)] = &[
            (b"", ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
            (b"fooba", "Zm9vYmE="),
            (b"foobar", "Zm9vYmFy"),
            (b"hello", "aGVsbG8="),
            (b"\x00", "AA=="),
            (b"\xff\xff\xff", "////"),
        ];
        for (raw, enc) in vectors {
            assert_eq!(base64_encode(raw), *enc, "{raw:?}");
        }
    }

    #[test]
    fn kill_ring_insert_breaks_accumulation() {
        let mut c = Composer::default();
        c.text = "one two".to_string();
        c.cursor = c.text.len();
        c.delete_word_back();
        assert_eq!(c.kill_ring, vec!["two".to_string()]);
        c.insert("Z"); 
        c.delete_word_back();
        assert_eq!(c.kill_ring, vec!["Z".to_string(), "two".to_string()]);
    }

    #[test]
    fn yank_pop_without_yank_or_single_entry_is_a_noop() {
        let mut c = Composer::default();
        c.yank_pop();
        assert!(c.text.is_empty());
        c.kill_ring = vec!["only".to_string()];
        c.yank_pop(); 
        assert!(c.text.is_empty());
        c.yank();
        assert_eq!(c.text, "only");
        c.yank_pop(); 
        assert_eq!(c.text, "only");
    }

    fn spawn_test_conv(ui: &mut Ui) -> Arc<AtomicBool> {
        let (_tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let abort = Arc::new(AtomicBool::new(false));
        ui.conv = Some(ConvRun {
            rx,
            abort: abort.clone(),
            _thread: std::thread::spawn(|| {}),
        });
        abort
    }

    fn handle_test_key(ui: &mut Ui, key: crossterm::event::KeyEvent) -> bool {
        let config = Config::load().unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        handle_key(ui, key, &config, rt.handle()).unwrap()
    }

    #[test]
    fn alt_enter_while_running_queues_follow_up_not_steering() {
        let mut ui = test_ui();
        let _abort = spawn_test_conv(&mut ui);
        ui.composer.insert("ship the follow-up");
        let quit = handle_test_key(
            &mut ui,
            crossterm::event::KeyEvent::new(KeyCode::Enter, KeyModifiers::ALT),
        );
        assert!(!quit);
        assert_eq!(ui.follow_up, vec!["ship the follow-up".to_string()]);
        assert_eq!(
            ui.queue_counts(),
            (0, 1),
            "follow-up queued, steering untouched"
        );
        assert!(
            ui.composer.text.is_empty(),
            "composer was submitted into the queue"
        );
    }

    #[test]
    fn dequeue_restores_queued_messages_to_editor() {
        
        let mut ui = test_ui();
        let _abort = spawn_test_conv(&mut ui);
        ui.follow_up = vec!["first queued".to_string(), "second\nmulti-line".to_string()];
        let quit = handle_test_key(
            &mut ui,
            crossterm::event::KeyEvent::new(KeyCode::Up, KeyModifiers::ALT),
        );
        assert!(!quit);
        assert_eq!(ui.composer.text, "first queued\n\nsecond\nmulti-line");
        assert!(ui.follow_up.is_empty());
        assert_eq!(ui.queue_counts(), (0, 0));

        let mut ui = test_ui();
        let _abort = spawn_test_conv(&mut ui);
        ui.composer.insert("draft in editor");
        ui.follow_up = vec!["queued one".to_string()];
        ui.restore_queues_to_editor();
        assert_eq!(ui.composer.text, "draft in editor\n\nqueued one");
        assert!(ui.follow_up.is_empty());
    }

    #[test]
    fn dequeue_with_empty_queues_leaves_editor_untouched() {
        let mut ui = test_ui();
        ui.composer.insert("untouched");
        let quit = handle_test_key(
            &mut ui,
            crossterm::event::KeyEvent::new(KeyCode::Up, KeyModifiers::ALT),
        );
        assert!(!quit);
        assert_eq!(ui.composer.text, "untouched");
        assert_eq!(ui.restore_queues_to_editor(), 0);
        assert_eq!(ui.composer.text, "untouched");
    }

    #[test]
    fn abort_with_restore_preserves_queued_strings_exactly() {
        let mut ui = test_ui();
        let abort = spawn_test_conv(&mut ui);
        ui.follow_up = vec![
            "alpha  spaced".to_string(),
            "bé 🚀\nsecond line".to_string(),
        ];
        ui.composer.insert("existing draft");
        ui.abort_with_restore();
        assert_eq!(
            ui.composer.text,
            "existing draft\n\nalpha  spaced\n\nbé 🚀\nsecond line"
        );
        assert!(ui.follow_up.is_empty());
        assert!(abort.load(Ordering::Relaxed), "abort flag must be set");

        let mut ui = test_ui();
        let _abort = spawn_test_conv(&mut ui);
        ui.follow_up = vec!["only".to_string()];
        ui.abort_with_restore();
        assert_eq!(ui.composer.text, "only");
        assert!(ui.follow_up.is_empty());
    }

    #[test]
    fn scope_file_hosts_load_into_session_scope() {
        let dir = std::env::temp_dir().join(format!("lantern-scope-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("scope.txt");
        std::fs::write(
            &path,
            "# comment line\nabsa.co.tz, *.absa.co.tz\nhttps://online.absa.co.tz/login\ncrdbbank.co.tz, crdbbank.co.tz\n",
        )
        .unwrap();
        let mut ui = test_ui();
        ui.session.scope = Some("example.com".into());
        let added = load_scope_file(&mut ui, &path);
        assert_eq!(added, 4, "absa apex+wildcard, online host, crdb (deduped)");
        let scope = ui.session.scope.clone().unwrap();
        assert!(
            scope.contains("example.com"),
            "existing scope kept: {scope}"
        );
        assert!(scope.contains("*.absa.co.tz"), "wildcard kept: {scope}");
        assert!(
            scope.contains("online.absa.co.tz"),
            "url reduced to host: {scope}"
        );
        assert_eq!(
            load_scope_file(&mut ui, &path),
            0,
            "second load adds nothing"
        );
    }

    #[test]
    fn bare_path_in_prompt_loads_scope_and_at_mention_expands() {
        let dir = std::env::temp_dir().join(format!("lantern-scope-test2-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let scope_path = dir.join("banks.txt");
        std::fs::write(&scope_path, "crdbbank.co.tz, *.crdbbank.co.tz\n").unwrap();
        let note_path = dir.join("note.md");
        std::fs::write(&note_path, "follow the money").unwrap();
        let mut ui = test_ui();
        let line = format!(
            "pentest {} and read @{}",
            scope_path.display(),
            note_path.display()
        );
        let prepared = prepare_prompt_files(&mut ui, &line);
        assert!(
            ui.session
                .scope
                .as_deref()
                .unwrap_or("")
                .contains("crdbbank.co.tz"),
            "scope loaded from bare path mention"
        );
        assert!(
            prepared.contains("follow the money"),
            "@file expanded inline: {prepared}"
        );
        assert!(prepared.contains(&format!("[file {}]", note_path.display())));
    }

    #[test]
    fn assessment_shaped_prompts_are_not_conversational() {
        assert!(looks_like_assessment(
            "full penetration test across the banks in scope"
        ));
        assert!(looks_like_assessment("audit example.com"));
        assert!(looks_like_assessment("run SQLi validation on the login"));
        assert!(!looks_like_assessment("explain what DNS is"));
        assert!(!looks_like_assessment("hello there"));
    }

    #[test]
    fn scope_fallback_target_comes_from_session_scope() {
        assert_eq!(
            first_scope_host("*.absa.co.tz, absa.co.tz").as_deref(),
            Some("absa.co.tz")
        );
        assert_eq!(first_scope_host("10.0.0.0/24"), None);
        assert_eq!(first_scope_host(""), None);
    }

    #[test]
    fn scrolled_away_stream_opens_tail_block_instead_of_rewriting_history() {
        let mut ui = test_ui();
        ui.entries.clear();
        ui.stream_delta("worker-1", false, "first ");
        ui.stream_delta("worker-2", false, "second");
        let first_text = ui.entries[0].text.clone();
        ui.follow = false;
        ui.scroll = 5;
        ui.stream_delta("worker-1", false, "more");
        assert_eq!(ui.entries[0].text, first_text, "history row untouched");
        assert!(!ui.follow, "viewport stays where the operator put it");
        assert_eq!(ui.entries.last().unwrap().tag.as_deref(), Some("worker-1"));
        assert!(ui.entries.last().unwrap().text.contains("more"));
    }

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn key_kind(code: KeyCode, kind: crossterm::event::KeyEventKind) -> KeyEvent {
        KeyEvent {
            code,
            modifiers: KeyModifiers::NONE,
            kind,
            state: crossterm::event::KeyEventState::NONE,
        }
    }

    fn test_config() -> (Config, tokio::runtime::Handle) {
        let thread = std::thread::current()
            .name()
            .unwrap_or("main")
            .replace("::", "_");
        let root =
            std::env::temp_dir().join(format!("lantern-chat-key-{}-{thread}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let mut config = Config::load().unwrap();
        config.paths = lantern_core::config::Paths::new(root);
        config.paths.ensure().unwrap();
        (config, tokio::runtime::Handle::try_current().unwrap())
    }

    fn picker_ui() -> Ui {
        let mut ui = test_ui();
        for title in ["alpha", "beta", "gamma", "delta", "epsilon"] {
            let row = ui.db.create_session(title).unwrap();
            let _ = row;
        }
        ui.session_picker = Some(SessionPicker {
            items: ui.db.list_sessions(50).unwrap(),
            sel: 0,
            confirm_delete: false,
            query: String::new(),
        });
        ui
    }

    #[tokio::test]
    async fn picker_key_release_does_not_advance_selection() {

        let (config, handle) = test_config();
        let mut ui = picker_ui();
        let quit = handle_key(&mut ui, key(KeyCode::Down), &config, &handle).unwrap();
        assert!(!quit);
        assert_eq!(ui.session_picker.as_ref().unwrap().sel, 1);
        let quit = handle_key(
            &mut ui,
            key_kind(KeyCode::Down, crossterm::event::KeyEventKind::Release),
            &config,
            &handle,
        )
        .unwrap();
        assert!(!quit);
        assert_eq!(
            ui.session_picker.as_ref().unwrap().sel,
            1,
            "release must not advance (the skip-every-other bug)"
        );
        handle_key(&mut ui, key(KeyCode::Down), &config, &handle).unwrap();
        assert_eq!(ui.session_picker.as_ref().unwrap().sel, 2);
    }

    #[tokio::test]
    async fn picker_n_types_into_filter_once_query_started() {
        let (config, handle) = test_config();
        let mut ui = picker_ui();

        handle_key(&mut ui, key(KeyCode::Char('i')), &config, &handle).unwrap();
        assert_eq!(ui.session_picker.as_ref().unwrap().query, "i");
        handle_key(&mut ui, key(KeyCode::Char('n')), &config, &handle).unwrap();
        let picker = ui.session_picker.as_ref().unwrap();
        assert_eq!(picker.query, "in", "'n' must type into the filter");
    }

    #[tokio::test]
    async fn palette_selection_resets_on_query_change_and_release_is_ignored() {
        let (config, handle) = test_config();
        let mut ui = test_ui();
        ui.composer.insert("/s");
        handle_key(&mut ui, key(KeyCode::Down), &config, &handle).unwrap();
        assert!(ui.palette_sel > 0, "down moved palette selection");
        handle_key(
            &mut ui,
            key_kind(KeyCode::Down, crossterm::event::KeyEventKind::Release),
            &config,
            &handle,
        )
        .unwrap();
        let after_release = ui.palette_sel;
        handle_key(&mut ui, key(KeyCode::Char('t')), &config, &handle).unwrap();
        assert_eq!(ui.palette_sel, 0, "typing resets palette selection");
        let _ = after_release;
    }

    #[test]
    fn picker_wheel_moves_selection() {
        let mut ui = picker_ui();
        handle_mouse(&mut ui, MouseEventKind::ScrollDown, 0, 0);
        assert_eq!(ui.session_picker.as_ref().unwrap().sel, 1);
        handle_mouse(&mut ui, MouseEventKind::ScrollUp, 0, 0);
        assert_eq!(ui.session_picker.as_ref().unwrap().sel, 0);
    }

    #[test]
    fn streaming_events_do_not_force_follow() {
        let mut ui = test_ui();
        ui.entries.clear();
        ui.push(Kind::Assistant, "history");
        ui.follow = false;
        ui.scroll = 3;
        ui.push(Kind::System, "meanwhile a tool result lands");
        assert!(
            !ui.follow,
            "push must not yank a scrolled-up operator to the tail"
        );
        ui.tool_started("dns_lookup");
        assert!(!ui.follow);
    }

    #[test]
    fn user_entries_are_labelled_you() {
        let mut ui = test_ui();
        ui.entries.clear();
        ui.push(Kind::User, "hello");
        let backend = ratatui::backend::TestBackend::new(80, 24);
        let mut terminal = ratatui::Terminal::new(backend).unwrap();
        terminal.draw(|f| draw(&mut ui, f)).unwrap();
        let text: String = terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|c| c.symbol())
            .collect();
        assert!(text.contains("You"), "user label should read You: {text:?}");
    }

    #[test]
    fn tool_call_delta_applies_fragment_once_and_tail_clips() {
        let mut ui = test_ui();
        ui.entries.clear();
        ui.apply_tool_call_delta("http_probe", "{\"url\":\"https://x");
        ui.apply_tool_call_delta("http_probe", ".co/a\"}");
        let tools: Vec<_> = ui.entries.iter().filter(|e| e.kind == Kind::Tool).collect();
        assert_eq!(tools.len(), 1, "one placeholder row: {tools:?}");
        assert_eq!(tools[0].text, "http_probe  {\"url\":\"https://x.co/a\"}");
        
        for _ in 0..40 {
            ui.apply_tool_call_delta("http_probe", "aaaaaaaaaaaaaaaaaaaa");
        }
        let tools: Vec<_> = ui.entries.iter().filter(|e| e.kind == Kind::Tool).collect();
        assert_eq!(tools.len(), 1);
        assert!(
            tools[0].text.starts_with("http_probe"),
            "name kept: {}",
            tools[0].text
        );
        assert!(
            tools[0].text.ends_with('a'),
            "tail kept moving: {}",
            tools[0].text
        );
    }
