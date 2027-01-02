//! Renders the interface into an in-memory terminal and checks what is on screen.

use super::app::{App, Tab};
use super::browser::{Browser, fixture::TempTree};
use super::logo::Logo;
use super::ui;
use super::{Cmd, Msg, NotOpened, ScanOptions, Screen, Tui, perform};
use engine::analysis::Analysis;
use engine::analysis::analyze_directory;
use engine::assess::Urgency;
use engine::detect::Language;
use engine::finding::{Confidence, Purpose};
use engine::i18n::Lang;
use engine::mosca::Mosca;
use engine::report::fixtures;
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use ratatui::crossterm::event::{KeyCode, MouseButton, MouseEventKind};

fn app_with(assessments: Vec<engine::assess::Assessment>) -> App {
    let analysis = Analysis {
        manifests: vec![],
        files: fixtures::files(),
        assessments,
        unassessed: vec![],
        unreadable: vec![],
    };
    let mut app = App::new(
        "project".into(),
        analysis,
        "2026-11".into(),
        false,
        Confidence::Low,
        Lang::En,
    );
    app.tab = Tab::Findings;
    app
}

fn app() -> App {
    app_with(fixtures::assessments())
}

fn screen(buffer: &Buffer) -> String {
    let area = buffer.area;
    let mut out = String::new();
    for y in 0..area.height {
        for x in 0..area.width {
            out.push_str(buffer[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

fn draw(app: &mut App, width: u16, height: u16) -> String {
    let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
    terminal.draw(|frame| ui::render(frame, app)).unwrap();
    screen(terminal.backend().buffer())
}

#[test]
fn wide_layout_shows_header_list_details_and_footer() {
    let screen = draw(&mut app(), 120, 32);
    for expected in [
        "agentq",
        "project",
        "knowledge base 2026-11",
        "Findings (3)",
        "ECDH (NIST curves)",
        "HIGH",
        "Details",
        "Why it matters",
        "Replace with",
        "ML-DSA",
        "3 use(s)",
        "3 acceptable",
        "hide OK: off",
        "back",
    ] {
        assert!(
            screen.contains(expected),
            "missing `{expected}` in:\n{screen}"
        );
    }
}

#[test]
fn narrow_layout_still_shows_the_list_and_the_details() {
    let screen = draw(&mut app(), 70, 30);
    assert!(screen.contains("Findings (3)"), "{screen}");
    assert!(screen.contains("Details"), "{screen}");
    assert!(screen.contains("ECDH (NIST curves)"), "{screen}");
}

#[test]
fn details_follow_the_selection() {
    let mut app = app();
    let first = draw(&mut app, 120, 32);
    assert!(first.contains("broken by Shor's algorithm"));
    assert!(first.contains("acceptable"));
    assert!(first.contains("signature"), "{first}");
    assert!(first.contains("ML-DSA"), "{first}");

    app.handle_key(KeyCode::Down);
    let second = draw(&mut app, 120, 32);
    assert!(second.contains("ECDH"), "{second}");
    assert!(second.contains("key exchange"), "{second}");
    assert!(second.contains("ML-KEM"), "{second}");

    app.handle_key(KeyCode::Char('G'));
    let last = draw(&mut app, 120, 32);
    assert!(
        last.contains("SHA-256") || last.contains("sha2-256") || last.contains("OK"),
        "{last}"
    );
}

#[test]
fn an_uncertain_purpose_shows_what_each_alternative_is_for() {
    let key = |confidence| fixtures::rsa_key(Purpose::Signature, Some(confidence), Lang::En);
    let other = "If used for key exchange:";

    let stated = draw(&mut app_with(vec![key(Confidence::High)]), 160, 48);
    assert!(stated.contains("Replace with"), "{stated}");
    assert!(!stated.contains(other), "{stated}");

    let inferred = draw(&mut app_with(vec![key(Confidence::Low)]), 160, 48);
    let at = |text: &str| {
        inferred
            .find(text)
            .unwrap_or_else(|| panic!("missing `{text}` in:\n{inferred}"))
    };
    assert_eq!(inferred.matches("Replace with").count(), 1, "{inferred}");
    assert!(at("Replace with (signature, inferred)") < at("• ML-DSA"));
    assert!(at("• SLH-DSA") < at(other));
    assert!(at(other) < at("• ML-KEM"));
    assert!(at("• ML-KEM") < at("If used for encryption:"));
    assert_eq!(inferred.matches("• ML-KEM").count(), 2, "{inferred}");
    assert!(at("If used for encryption:") < at("with a symmetric cipher"));
}

#[test]
fn safe_findings_show_no_replacement() {
    let mut app = app();
    app.handle_key(KeyCode::Char('G'));
    let screen = draw(&mut app, 120, 32);
    assert!(!screen.contains("Replace with"), "{screen}");
}

#[test]
fn empty_analysis_says_nothing_was_found() {
    let mut app = app_with(vec![]);
    let screen = draw(&mut app, 100, 24);
    assert!(screen.contains("No cryptographic use found."), "{screen}");
    assert!(screen.contains("Nothing selected."), "{screen}");
}

#[test]
fn filters_that_hide_everything_explain_why() {
    let safe_only: Vec<_> = fixtures::assessments()
        .into_iter()
        .filter(|a| a.urgency == Urgency::None)
        .collect();
    let mut app = app_with(safe_only);
    app.handle_key(KeyCode::Char('s'));
    let screen = draw(&mut app, 100, 24);
    assert!(screen.contains("hidden by the filters"), "{screen}");
    assert!(screen.contains("hide OK: on"), "{screen}");
}

#[test]
fn help_overlay_lists_the_keys() {
    let mut app = app();
    app.handle_key(KeyCode::Char('?'));
    let screen = draw(&mut app, 100, 30);
    for expected in [
        "Help",
        "select a finding",
        "scan the directory again",
        "back to the menu",
    ] {
        assert!(
            screen.contains(expected),
            "missing `{expected}` in:\n{screen}"
        );
    }
}

#[test]
fn long_details_can_be_scrolled_to_the_very_end() {
    let mut app = app();
    // The ECDH, whose notes end the details.
    app.handle_key(KeyCode::Down);
    let top = draw(&mut app, 100, 16);
    assert!(
        app.detail_max_scroll > 0,
        "the details should not fit in 16 rows"
    );
    // Only in the details: the header of the list says "Urgency" too.
    assert!(top.contains("NIST status"));
    assert!(
        !top.contains("Advice"),
        "the end should be off screen:\n{top}"
    );

    while app.detail_scroll < app.detail_max_scroll {
        app.handle_key(KeyCode::PageDown);
        draw(&mut app, 100, 16);
    }
    let bottom = draw(&mut app, 100, 16);
    assert!(!bottom.contains("NIST status"), "{bottom}");
    // The last advice line is fully visible: nothing is cut off at the end.
    assert!(bottom.contains("ciphertext 1088 bytes"), "{bottom}");

    app.handle_key(KeyCode::PageUp);
    assert_ne!(draw(&mut app, 100, 16), bottom);
}

#[test]
fn rescan_message_appears_in_the_footer() {
    let mut app = app();
    app.replace(Analysis {
        manifests: vec![],
        files: fixtures::files(),
        assessments: fixtures::assessments(),
        unassessed: vec![],
        unreadable: vec![],
    });
    let screen = draw(&mut app, 140, 24);
    assert!(
        screen.contains("Scanned again: 3 use(s) in 4 file(s)"),
        "{screen}"
    );
}

#[test]
fn tiny_terminals_do_not_panic() {
    for (width, height) in [(1, 1), (10, 3), (30, 8), (200, 5)] {
        let mut app = app();
        app.handle_key(KeyCode::Char('?'));
        draw(&mut app, width, height);
        app.handle_key(KeyCode::Char('?'));
        draw(&mut app, width, height);
    }
}

#[test]
fn help_overlay_explains_every_urgency_level() {
    let mut app = app();
    app.handle_key(KeyCode::Char('?'));
    let screen = draw(&mut app, 100, 30);
    for expected in ["HIGH", "MED ", "LOW ", "OK  ", "nothing scheduled"] {
        assert!(
            screen.contains(expected),
            "missing `{expected}` in:\n{screen}"
        );
    }
}

#[test]
fn overview_shows_totals_and_rankings() {
    let mut app = app();
    app.handle_key(KeyCode::Char('1'));
    let screen = draw(&mut app, 120, 34);
    for expected in [
        "1 Overview",
        "2 Findings (3)",
        "Not allowed",
        "Phasing out",
        "Acceptable",
        "By urgency",
        "Top algorithms",
        "ECDH (NIST curves)",
        "Review first",
        "src/b.ts",
        "Languages",
        "JS/TS",
        "(50%)",
    ] {
        assert!(
            screen.contains(expected),
            "missing `{expected}` in:\n{screen}"
        );
    }
    // The findings list belongs to the other tab.
    assert!(!screen.contains("Why it matters"), "{screen}");
}

#[test]
fn overview_says_which_languages_were_not_analyzed() {
    for (lang, note) in [(Lang::En, "not analyzed"), (Lang::PtBr, "não analisada")] {
        let mut app = app_in(lang);
        app.handle_key(KeyCode::Char('1'));
        let screen = draw(&mut app, 80, 24);
        let row = |label: &str| screen.lines().find(|l| l.contains(label)).unwrap();
        assert!(row("Go  ").contains(note), "{screen}");
        assert!(row("Go  ").contains("1 (25%)"), "{screen}");
        assert!(!row("JS/TS").contains(note), "{screen}");
    }
}

#[test]
fn overview_says_how_many_languages_did_not_fit() {
    let mut app = app();
    app.replace(Analysis {
        manifests: vec![],
        files: Language::ALL[..20]
            .iter()
            .map(|language| ("a".into(), *language))
            .collect(),
        assessments: vec![],
        unassessed: vec![],
        unreadable: vec![],
    });
    app.handle_key(KeyCode::Char('1'));
    let screen = draw(&mut app, 80, 24);
    let shown = screen.lines().filter(|l| l.contains("1 (5%)")).count();
    assert!(shown > 0, "{screen}");
    assert!(
        screen.contains(&format!("+{} more", 20 - shown)),
        "{screen}"
    );
}

#[test]
fn overview_has_a_message_when_there_is_nothing_to_show() {
    let mut app = app_with(vec![]);
    app.handle_key(KeyCode::Char('1'));
    let screen = draw(&mut app, 110, 30);
    assert!(screen.contains("No cryptographic use to show."), "{screen}");
}

#[test]
fn overview_survives_small_terminals() {
    for (width, height) in [(1, 1), (20, 6), (50, 14), (90, 40)] {
        let mut app = app();
        app.handle_key(KeyCode::Char('1'));
        draw(&mut app, width, height);
    }
}

fn click(app: &mut App, column: u16, row: u16) {
    app.handle_mouse(MouseEventKind::Down(MouseButton::Left), column, row);
}

#[test]
fn clicking_a_tab_switches_to_it() {
    let mut app = app();
    draw(&mut app, 120, 32);
    let overview = app
        .areas
        .tabs
        .iter()
        .find(|(_, t)| *t == Tab::Overview)
        .unwrap()
        .0;
    click(&mut app, overview.x + 1, overview.y);
    assert_eq!(app.tab, Tab::Overview);

    draw(&mut app, 120, 32);
    let findings = app
        .areas
        .tabs
        .iter()
        .find(|(_, t)| *t == Tab::Findings)
        .unwrap()
        .0;
    click(&mut app, findings.x + findings.width - 1, findings.y);
    assert_eq!(app.tab, Tab::Findings);
}

#[test]
fn clicking_a_finding_selects_it() {
    let mut app = app();
    draw(&mut app, 120, 32);
    let list = app.areas.list;
    // Each finding takes one row.
    click(&mut app, list.x + 2, list.y + 2);
    assert_eq!(app.selected, 2);
    click(&mut app, list.x + 2, list.y);
    assert_eq!(app.selected, 0);
    // Below the last finding nothing changes.
    click(&mut app, list.x + 2, list.y + 5);
    assert_eq!(app.selected, 0);
    // Neither does a click outside the list.
    click(&mut app, 0, 0);
    assert_eq!(app.selected, 0);
    assert!(draw(&mut app, 120, 32).contains("ECDH (NIST curves)"));
}

#[test]
fn the_wheel_moves_the_selection_over_the_list_and_scrolls_the_details() {
    let mut app = app();
    draw(&mut app, 100, 16);
    let list = app.areas.list;
    app.handle_mouse(MouseEventKind::ScrollDown, list.x + 1, list.y + 1);
    app.handle_mouse(MouseEventKind::ScrollDown, list.x + 1, list.y + 1);
    assert_eq!(app.selected, 2);
    app.handle_mouse(MouseEventKind::ScrollUp, list.x + 1, list.y + 1);
    assert_eq!(app.selected, 1);

    draw(&mut app, 100, 16);
    assert!(app.detail_max_scroll > 0);
    let details = app.areas.details;
    app.handle_mouse(MouseEventKind::ScrollDown, details.x + 1, details.y + 1);
    assert_eq!(app.detail_scroll, 3.min(app.detail_max_scroll));
    app.handle_mouse(MouseEventKind::ScrollUp, details.x + 1, details.y + 1);
    assert_eq!(app.detail_scroll, 0);
}

#[test]
fn clicking_an_urgency_on_the_overview_opens_its_first_finding() {
    let mut app = app();
    app.handle_key(KeyCode::Char('1'));
    draw(&mut app, 120, 34);
    let row = |u: Urgency| {
        app.areas
            .urgency_rows
            .iter()
            .find(|(_, x)| *x == u)
            .unwrap()
            .0
    };

    let high = row(Urgency::High);
    click(&mut app, high.x + 2, high.y);
    assert_eq!(app.tab, Tab::Findings);
    assert_eq!(
        app.selected_assessment().unwrap().finding.algorithm,
        "ecdsa"
    );

    app.handle_key(KeyCode::Char('1'));
    draw(&mut app, 120, 34);
    let low = app
        .areas
        .urgency_rows
        .iter()
        .find(|(_, x)| *x == Urgency::Low)
        .unwrap()
        .0;
    click(&mut app, low.x + 2, low.y);
    // Nothing is LOW in the fixtures: stay on the overview and say so.
    assert_eq!(app.tab, Tab::Overview);
    assert!(draw(&mut app, 120, 34).contains("No finding with that urgency"));
}

#[test]
fn a_click_closes_the_help_and_the_wheel_is_ignored_meanwhile() {
    let mut app = app();
    app.handle_key(KeyCode::Char('?'));
    draw(&mut app, 100, 30);
    let list = app.areas.list;
    app.handle_mouse(MouseEventKind::ScrollDown, list.x + 1, list.y + 1);
    assert_eq!(app.selected, 0);
    click(&mut app, list.x + 1, list.y + 3);
    assert!(!app.show_help);
    assert_eq!(
        app.selected, 0,
        "the click that closes the help does not also select"
    );
}

#[test]
fn mouse_events_on_a_tiny_terminal_do_not_panic() {
    let mut app = app();
    draw(&mut app, 5, 3);
    for (column, row) in [(0, 0), (4, 2), (200, 200)] {
        click(&mut app, column, row);
        app.handle_mouse(MouseEventKind::ScrollDown, column, row);
    }
}

fn draw_tui(tui: &mut Tui, width: u16, height: u16) -> String {
    let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
    terminal.draw(|frame| tui.render(frame)).unwrap();
    screen(terminal.backend().buffer())
}

/// Does what the commands ask for, right here, and delivers the results.
fn settle(tui: &mut Tui) {
    loop {
        let commands = tui.drain_commands();
        if commands.is_empty() {
            break;
        }
        for command in commands {
            let Cmd::Scan { id, path, lang } = command else {
                continue;
            };
            let analysis = analyze_directory(&path, lang);
            tui.update(Msg::Scanned {
                id,
                path,
                lang,
                analysis,
            });
        }
    }
}

fn press(tui: &mut Tui, code: KeyCode) {
    tui.update(Msg::Key(code));
    settle(tui);
}

/// Starts the interface and lets the first scan finish.
fn started(
    path: Option<&std::path::Path>,
    hide_safe: bool,
    confidence: Confidence,
    lang: Lang,
) -> Tui {
    let mut tui = Tui::start(path, hide_safe, confidence, lang);
    settle(&mut tui);
    tui
}

fn sample() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .unwrap()
        .join("samples/node-shop")
}

#[test]
fn the_browser_shows_folders_hints_and_the_way_to_analyze() {
    let tree = TempTree::new();
    let mut tui = Tui::start(None, false, Confidence::Low, Lang::En);
    tui.screen = Screen::Browse(Browser::new(tree.0.clone()));
    let screen = draw_tui(&mut tui, 110, 22);
    for expected in [
        "Choose a project to analyze",
        "Analyze this folder",
        "parent folder",
        "alpha/",
        "Node project",
        "Beta/",
        "git repository",
        "gamma/",
        "analyze here",
    ] {
        assert!(
            screen.contains(expected),
            "missing `{expected}` in:\n{screen}"
        );
    }
    assert!(!screen.contains(".hidden"), "{screen}");
}

#[test]
fn the_browser_explains_when_a_folder_cannot_be_opened() {
    let tree = TempTree::new();
    let mut browser = Browser::new(tree.0.clone());
    browser.open(tree.0.join("missing"));
    let mut tui = Tui::start(None, false, Confidence::Low, Lang::En);
    tui.screen = Screen::Browse(browser);
    assert!(draw_tui(&mut tui, 110, 22).contains("Cannot open"));
}

#[test]
fn a_path_skips_the_browser() {
    let tui = started(Some(&sample()), false, Confidence::Low, Lang::En);
    let Screen::Results(app) = &tui.screen else {
        panic!("expected the results")
    };
    assert_eq!(app.visible().len(), 27);
}

#[test]
fn choosing_a_folder_shows_its_results_and_b_goes_back() {
    let samples = sample().parent().unwrap().to_path_buf();
    let mut tui = Tui::start(None, true, Confidence::Medium, Lang::En);
    tui.screen = Screen::Browse(Browser::new(samples.clone()));

    // Go into node-shop and analyze it.
    let Screen::Browse(browser) = &mut tui.screen else {
        unreachable!()
    };
    browser.select_path(&std::fs::canonicalize(sample()).unwrap());
    press(&mut tui, KeyCode::Enter);
    press(&mut tui, KeyCode::Char('a'));

    let Screen::Results(app) = &tui.screen else {
        panic!("expected the results")
    };
    assert!(app.root.ends_with("node-shop"));
    // The settings given on the command line carry over.
    assert!(app.hide_safe);
    assert_eq!(app.min_confidence, Confidence::Medium);
    assert!(draw_tui(&mut tui, 120, 34).contains("Overview"));

    // "b" returns to the folder that holds the project, with it selected.
    press(&mut tui, KeyCode::Char('b'));
    let Screen::Browse(browser) = &tui.screen else {
        panic!("expected the browser")
    };
    assert_eq!(browser.dir, std::fs::canonicalize(&samples).unwrap());
    assert_eq!(browser.entries[browser.selected].name, "node-shop");
}

#[test]
fn q_steps_back_and_only_the_menu_quits() {
    let mut tui = Tui::start(None, false, Confidence::Low, Lang::En);
    press(&mut tui, KeyCode::Char('q'));
    assert!(tui.should_quit());

    let mut tui = started(Some(&sample()), false, Confidence::Low, Lang::En);
    press(&mut tui, KeyCode::Char('q'));
    assert!(!tui.should_quit());
    assert!(matches!(tui.screen, Screen::Menu(_)));
    press(&mut tui, KeyCode::Char('q'));
    assert!(tui.should_quit());
}

#[test]
fn rescan_keeps_the_results_screen() {
    let mut tui = started(Some(&sample()), false, Confidence::Low, Lang::En);
    press(&mut tui, KeyCode::Char('r'));
    let Screen::Results(app) = &tui.screen else {
        panic!("expected the results")
    };
    assert_eq!(app.visible().len(), 27);
    assert!(app.status.as_deref().unwrap().contains("27 use(s)"));
}

#[test]
fn mouse_events_reach_the_active_screen() {
    let tree = TempTree::new();
    let mut tui = Tui::start(None, false, Confidence::Low, Lang::En);
    tui.screen = Screen::Browse(Browser::new(tree.0.clone()));
    draw_tui(&mut tui, 110, 22);
    let Screen::Browse(browser) = &tui.screen else {
        unreachable!()
    };
    let list = browser.list_area;
    tui.update(Msg::Mouse {
        kind: MouseEventKind::Down(MouseButton::Left),
        column: list.x + 3,
        row: list.y + 2,
    });
    let Screen::Browse(browser) = &tui.screen else {
        unreachable!()
    };
    assert_eq!(browser.selected, 2);
}

#[test]
fn the_details_rate_the_purpose_and_the_detection_apart() {
    let mut app = app_with(fixtures::assessments_with_inferred_purpose());
    assert_eq!(
        app.selected_assessment().unwrap().finding.algorithm,
        "ecdsa"
    );
    let screen = draw(&mut app, 130, 34);
    for expected in [
        // The longest label still leaves a space before its value.
        "NIST status acceptable",
        "Purpose     signature (inferred, medium confidence)",
        "Confidence  High",
    ] {
        assert!(
            screen.contains(expected),
            "missing `{expected}` in:\n{screen}"
        );
    }

    // The next finding states its purpose, so nothing was inferred.
    app.handle_key(KeyCode::Down);
    let screen = draw(&mut app, 130, 34);
    assert!(
        screen.contains("Purpose     key exchange (high confidence)"),
        "{screen}"
    );
    assert!(!screen.contains("inferred"), "{screen}");
}

/// The column where `text` starts on a line.
fn column_of(line: &str, text: &str) -> usize {
    let at = line
        .find(text)
        .unwrap_or_else(|| panic!("no `{text}` in: {line}"));
    line[..at].chars().count()
}

/// The header of the findings table and its first row, without the details
/// beside them.
fn header_and_first_row(app: &mut App, width: u16, height: u16) -> (String, String) {
    let screen = draw(app, width, height);
    let list = app.areas.list;
    let line = |at: u16| -> String {
        let line = screen.lines().nth(usize::from(at)).unwrap();
        let columns = line.chars().skip(usize::from(list.x));
        columns.take(usize::from(list.width)).collect()
    };
    (line(list.y - 1), line(list.y))
}

#[test]
fn the_findings_table_has_a_header_over_its_columns() {
    for (lang, titles) in [
        (Lang::En, ["Urgency", "Algorithm", "Purpose", "Location"]),
        (Lang::PtBr, ["Urgência", "Algoritmo", "Propósito", "Local"]),
    ] {
        let mut app = app_in(lang);
        let (header, row) = header_and_first_row(&mut app, 180, 30);
        let first = app.selected_assessment().unwrap();
        let cells = [
            lang.badge(first.urgency),
            &first.algorithm_name,
            lang.purpose(first.finding.purpose),
            "src/b.ts:7",
        ];
        for (title, cell) in titles.into_iter().zip(cells) {
            assert_eq!(
                column_of(&header, title),
                column_of(&row, cell),
                "{header}\n{row}"
            );
        }

        // The header is not a finding: a click on it selects nothing.
        app.handle_key(KeyCode::Down);
        let list = app.areas.list;
        click(&mut app, list.x + 2, list.y - 1);
        assert_eq!(app.selected, 1);
    }
}

#[test]
fn the_findings_header_follows_the_room_there_is() {
    // No room for the location: its title goes with it.
    let (header, row) = header_and_first_row(&mut app(), 100, 30);
    assert!(header.contains("Algorithm"), "{header}");
    assert!(!header.contains("Location"), "{header}");
    assert!(!row.contains("src/"), "{row}");

    // Room for a single row: the finding stays and the header goes.
    let mut app = app();
    let screen = draw(&mut app, 70, 14);
    assert_eq!(app.areas.list.height, 1, "{screen}");
    assert!(screen.contains("ECDSA"), "{screen}");
    assert!(!screen.contains("Algorithm"), "{screen}");
}

fn app_in(lang: Lang) -> App {
    let mut app = App::new(
        "project".into(),
        Analysis {
            manifests: vec![],
            files: fixtures::files(),
            assessments: engine::assess::assess_all(
                &fixtures::assessments()
                    .iter()
                    .map(|a| a.finding.clone())
                    .collect::<Vec<_>>(),
                engine::knowledge::KnowledgeBase::embedded(),
                lang,
            ),
            unassessed: vec![],
            unreadable: vec![],
        },
        "2026-11".into(),
        false,
        Confidence::Low,
        lang,
    );
    app.tab = Tab::Findings;
    app
}

#[test]
fn the_findings_page_in_portuguese() {
    let screen = draw(&mut app_in(Lang::PtBr), 130, 34);
    for expected in [
        "1 Visão geral",
        "2 Achados (3)",
        "4 arquivo(s) · base de conhecimento 2026-11",
        "Achados (3)",
        "ALTA",
        "troca de chaves",
        "Detalhes",
        "Urgência",
        "alta",
        "quebrado pelo algoritmo de Shor",
        "Propósito",
        "Biblioteca",
        "troca de chaves (confiança alta)",
        "Status NIST aceitável",
        "Confiança   Alta",
        "Código",
        "Por que importa",
        "Substituir por",
        "3 uso(s)",
        "3 aceitável",
        "ocultar OK: desativado · confiança mínima: Baixa",
        "voltar",
    ] {
        assert!(
            screen.contains(expected),
            "missing `{expected}` in:\n{screen}"
        );
    }
    assert!(!screen.contains("Why it matters"), "{screen}");
}

#[test]
fn the_overview_in_portuguese() {
    let mut app = app_in(Lang::PtBr);
    app.handle_key(KeyCode::Char('1'));
    let screen = draw(&mut app, 130, 34);
    for expected in [
        "Não permitidos",
        "proibidos ou não aprovados",
        "Em desuso",
        "Aceitáveis",
        "aprovados pelo NIST",
        "Por urgência",
        "Algoritmos mais usados",
        "Revisar primeiro",
        "Linguagens",
    ] {
        assert!(
            screen.contains(expected),
            "missing `{expected}` in:\n{screen}"
        );
    }
}

#[test]
fn the_help_in_portuguese_fits_and_lists_the_language_key() {
    let mut app = app_in(Lang::PtBr);
    app.handle_key(KeyCode::Char('?'));
    let screen = draw(&mut app, 100, 34);
    for expected in [
        "Ajuda",
        "selecionar um achado",
        "analisar a pasta de novo",
        "trocar o idioma",
        "ALTA  proibido, não aprovado",
        "BAIXA depreciado",
        "aceitável pelo NIST, nada agendado",
    ] {
        assert!(
            screen.contains(expected),
            "missing `{expected}` in:\n{screen}"
        );
    }
}

#[test]
fn the_l_key_switches_the_language_and_rewrites_the_advice() {
    let mut app = app();
    app.handle_key(KeyCode::Down);
    assert!(draw(&mut app, 130, 34).contains("Why it matters"));
    let before = app.selected_assessment().unwrap().advice.clone();

    app.handle_key(KeyCode::Char('L'));
    assert_eq!(app.lang, Lang::PtBr);
    let screen = draw(&mut app, 130, 34);
    assert!(screen.contains("Por que importa"), "{screen}");
    assert_ne!(app.selected_assessment().unwrap().advice, before);
    assert!(
        app.selected_assessment().unwrap().advice[0].contains("esquema híbrido"),
        "{:?}",
        app.selected_assessment().unwrap().advice
    );
    // The order and the selection do not change with the language.
    assert_eq!(app.selected_assessment().unwrap().finding.algorithm, "ecdh");

    app.handle_key(KeyCode::Char('L'));
    assert_eq!(app.lang, Lang::En);
    assert!(draw(&mut app, 130, 34).contains("Why it matters"));
}

#[test]
fn the_language_survives_moving_between_screens() {
    let mut tui = started(Some(&sample()), false, Confidence::Low, Lang::En);
    press(&mut tui, KeyCode::Char('L'));
    assert!(draw_tui(&mut tui, 130, 34).contains("Visão geral"));

    press(&mut tui, KeyCode::Char('b'));
    let browser = draw_tui(&mut tui, 110, 24);
    for expected in [
        "Escolha um projeto para analisar",
        "Analisar esta pasta",
        "pasta acima",
        "analisar aqui",
    ] {
        assert!(
            browser.contains(expected),
            "missing `{expected}` in:\n{browser}"
        );
    }

    // Switching back in the browser sticks when a project is opened again.
    press(&mut tui, KeyCode::Char('L'));
    assert!(draw_tui(&mut tui, 110, 24).contains("Choose a project to analyze"));
    press(&mut tui, KeyCode::Char('a'));
    assert!(draw_tui(&mut tui, 130, 34).contains("Overview"));
}

#[test]
fn the_browser_hints_and_errors_are_translated() {
    let tree = TempTree::new();
    let mut browser = Browser::new(tree.0.clone());
    browser.open(tree.0.join("missing"));
    let mut tui = Tui::start(None, false, Confidence::Low, Lang::PtBr);
    tui.screen = Screen::Browse(browser);
    let screen = draw_tui(&mut tui, 120, 24);
    assert!(screen.contains("Projeto Node"), "{screen}");
    assert!(screen.contains("repositório git"), "{screen}");
    assert!(screen.contains("Não foi possível abrir"), "{screen}");
    assert!(screen.contains("Pastas (3)"), "{screen}");
}

#[test]
fn the_rescan_status_is_translated() {
    let mut app = app_in(Lang::PtBr);
    app.replace(Analysis {
        manifests: vec![],
        files: fixtures::files(),
        assessments: fixtures::assessments(),
        unassessed: vec![],
        unreadable: vec![],
    });
    // It is visible even on a terminal too narrow for the whole summary.
    assert!(draw(&mut app, 80, 24).contains("Análise refeita: 3 uso(s) em 4 arquivo(s)"));
}

#[test]
fn a_path_shows_a_loading_screen_until_the_scan_arrives() {
    let mut tui = Tui::start(Some(&sample()), false, Confidence::Low, Lang::En);
    assert!(tui.is_busy());
    let loading = draw_tui(&mut tui, 100, 20);
    assert!(loading.contains("Analyzing"), "{loading}");
    // The fixed-width panel can clip the end of an absolute path. Check the
    // complete requested path on the scan command below instead.
    assert!(loading.contains("Esc cancels"), "{loading}");
    assert!(loading.contains("⠋"), "{loading}");

    let commands = tui.drain_commands();
    assert_eq!(commands.len(), 1);
    let Cmd::Scan { path, .. } = &commands[0] else {
        unreachable!()
    };
    assert_eq!(path, &sample());

    // The scan finishes: the results replace the loading screen.
    let Some(Cmd::Scan { id, path, lang }) = commands.into_iter().next() else {
        unreachable!()
    };
    let analysis = analyze_directory(&path, lang);
    tui.update(Msg::Scanned {
        id,
        path,
        lang,
        analysis,
    });
    assert!(!tui.is_busy());
    assert!(matches!(tui.screen, Screen::Results(_)));
}

#[test]
fn ticks_move_the_spinner() {
    let mut tui = Tui::start(Some(&sample()), false, Confidence::Low, Lang::En);
    let first = draw_tui(&mut tui, 100, 20);
    // The spinner changes every third tick; the text shimmers on each one.
    for _ in 0..3 {
        tui.update(Msg::Tick);
    }
    let second = draw_tui(&mut tui, 100, 20);
    assert!(first.contains("⠋") && !first.contains("⠙"));
    assert!(second.contains("⠙") && !second.contains("⠋"));
}

#[test]
fn escape_cancels_the_loading_and_a_late_result_is_ignored() {
    let mut tui = Tui::start(Some(&sample()), false, Confidence::Low, Lang::En);
    let Some(Cmd::Scan { id, path, lang }) = tui.drain_commands().into_iter().next() else {
        unreachable!()
    };

    tui.update(Msg::Key(KeyCode::Esc));
    assert!(!tui.is_busy());
    let Screen::Browse(browser) = &tui.screen else {
        panic!("expected the browser")
    };
    assert_eq!(browser.entries[browser.selected].name, "node-shop");

    // The cancelled scan still finishes in the background; nobody wants it.
    let analysis = analyze_directory(&path, lang);
    tui.update(Msg::Scanned {
        id,
        path,
        lang,
        analysis,
    });
    assert!(matches!(tui.screen, Screen::Browse(_)));
}

#[test]
fn only_the_latest_scan_counts() {
    let mut tui = started(Some(&sample()), false, Confidence::Low, Lang::En);
    // Two rescans in a row: the second is ignored while the first runs.
    tui.update(Msg::Key(KeyCode::Char('r')));
    tui.update(Msg::Key(KeyCode::Char('r')));
    assert_eq!(tui.drain_commands().len(), 1);
}

#[test]
fn a_rescan_keeps_the_results_on_screen_while_it_runs() {
    let mut tui = started(Some(&sample()), false, Confidence::Low, Lang::En);
    tui.update(Msg::Key(KeyCode::Down));
    tui.update(Msg::Key(KeyCode::Char('r')));
    assert!(tui.is_busy());
    let screen = draw_tui(&mut tui, 140, 34);
    assert!(screen.contains("Scanning…"), "{screen}");
    assert!(
        screen.contains("Overview"),
        "the results stay visible:\n{screen}"
    );

    settle(&mut tui);
    assert!(!tui.is_busy());
    let screen = draw_tui(&mut tui, 140, 34);
    assert!(!screen.contains("Scanning…"), "{screen}");
    let Screen::Results(app) = &tui.screen else {
        panic!("expected the results")
    };
    assert!(!app.scanning);
    assert!(app.status.as_deref().unwrap().contains("27 use(s)"));
}

#[test]
fn ctrl_c_quits_from_every_screen() {
    for mut tui in [
        Tui::start(None, false, Confidence::Low, Lang::En),
        Tui::start(Some(&sample()), false, Confidence::Low, Lang::En),
        started(Some(&sample()), false, Confidence::Low, Lang::En),
    ] {
        tui.update(Msg::Quit);
        assert!(tui.should_quit());
    }
}

#[test]
fn the_language_chosen_while_loading_wins() {
    let mut tui = Tui::start(Some(&sample()), false, Confidence::Low, Lang::En);
    tui.update(Msg::Key(KeyCode::Char('L')));
    assert!(draw_tui(&mut tui, 100, 20).contains("Analisando"));
    // The scan was started in English, but the user has moved to Portuguese.
    settle(&mut tui);
    let Screen::Results(app) = &tui.screen else {
        panic!("expected the results")
    };
    assert_eq!(app.lang, Lang::PtBr);
    // The advice was written in Portuguese, whichever finding comes first.
    assert!(app.visible().iter().any(|a| {
        a.explanation.contains("colher agora") || a.advice.iter().any(|t| t.contains("híbrido"))
    }));
}

#[test]
fn a_scan_runs_on_a_background_thread_and_reports_back() {
    let (tx, rx) = std::sync::mpsc::channel();
    perform(
        Cmd::Scan {
            id: 7,
            path: sample(),
            lang: Lang::En,
        },
        &tx,
        ScanOptions::default(),
    );
    let msg = rx
        .recv_timeout(std::time::Duration::from_secs(30))
        .expect("the scan should finish");
    let Msg::Scanned { id, analysis, .. } = msg else {
        panic!("expected Scanned")
    };
    assert_eq!(id, 7);
    assert_eq!(analysis.assessments.len(), 27);
}

/// What the runtime finds in `path` when the program was started with `options`.
fn scanned_with(path: std::path::PathBuf, options: ScanOptions) -> Analysis {
    let (tx, rx) = std::sync::mpsc::channel();
    let lang = Lang::En;
    perform(Cmd::Scan { id: 1, path, lang }, &tx, options);
    match rx.recv_timeout(std::time::Duration::from_secs(30)) {
        Ok(Msg::Scanned { analysis, .. }) => analysis,
        _ => panic!("the scan should finish"),
    }
}

#[test]
fn a_scan_uses_the_years_the_program_was_started_with() {
    let ecdh = |mosca: Mosca| {
        let options = ScanOptions {
            mosca,
            ..ScanOptions::default()
        };
        scanned_with(sample(), options)
            .assessments
            .into_iter()
            .find(|a| a.finding.algorithm == "ecdh")
            .expect("the sample has an ECDH key exchange")
    };
    let default = ecdh(Mosca::default());
    let relaxed = ecdh(Mosca {
        confidentiality_years: 0,
        migration_years: 0,
        ..Mosca::default()
    });
    assert_eq!(default.urgency, Urgency::High);
    assert!(relaxed.urgency < Urgency::High);
    // x + y goes from 10 + 5 to 0.
    assert_eq!(
        relaxed.margin_years.unwrap(),
        default.margin_years.unwrap() - 15
    );
}

#[test]
fn a_scan_looks_inside_the_tests_only_when_the_program_was_told_to() {
    // Everything in this folder is under `fixtures`, which counts as tests.
    let folder = || sample().ancestors().nth(2).unwrap().join("tests");
    let without = scanned_with(folder(), ScanOptions::default());
    assert!(without.files.is_empty());
    let with = scanned_with(
        folder(),
        ScanOptions {
            include_tests: true,
            ..ScanOptions::default()
        },
    );
    assert!(!with.files.is_empty());
    assert!(!with.assessments.is_empty());
}

fn java_sample() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .unwrap()
        .join("tests/fixtures/java_crypto")
}

#[test]
fn java_scan_shows_findings_filters_and_portuguese() {
    let mut tui = Tui::start(Some(&java_sample()), false, Confidence::Low, Lang::En);
    settle(&mut tui);
    let Screen::Results(app) = &tui.screen else {
        panic!("expected the results")
    };
    assert_eq!(app.file_count, 2);
    assert!(
        app.visible()
            .iter()
            .any(|a| a.finding.algorithm == "rsa" && a.finding.purpose == Purpose::Signature)
    );

    press(&mut tui, KeyCode::Char('2'));
    let english = draw_tui(&mut tui, 120, 32);
    assert!(english.contains("ClassicCrypto.java"), "{english}");
    assert!(english.contains("RSA"), "{english}");

    press(&mut tui, KeyCode::Char('L'));
    let portuguese = draw_tui(&mut tui, 120, 32);
    assert!(
        portuguese.contains("assinatura") || portuguese.contains("Assinatura"),
        "{portuguese}"
    );

    let before = match &tui.screen {
        Screen::Results(app) => app.visible().len(),
        _ => panic!("expected the results"),
    };
    press(&mut tui, KeyCode::Char('s'));
    let after = match &tui.screen {
        Screen::Results(app) => app.visible().len(),
        _ => panic!("expected the results"),
    };
    assert!(after < before);
}

#[test]
fn the_busy_state_follows_the_scans() {
    let mut tui = Tui::start(None, false, Confidence::Low, Lang::En);
    assert!(!tui.is_busy());
    tui.update(Msg::Key(KeyCode::Enter));
    let Screen::Browse(browser) = &mut tui.screen else {
        unreachable!()
    };
    browser.select_path(&std::fs::canonicalize(sample().parent().unwrap()).unwrap());
    // Pressing "a" in the browser analyzes the folder being shown.
    tui.update(Msg::Key(KeyCode::Char('a')));
    assert!(tui.is_busy());
    assert!(matches!(tui.screen, Screen::Loading(_)));
    settle(&mut tui);
    assert!(!tui.is_busy());
}

fn menu_tui() -> Tui {
    Tui::start(None, false, Confidence::Low, Lang::En)
}

#[test]
fn without_a_path_it_starts_on_the_main_menu() {
    let mut tui = menu_tui();
    let screen = draw_tui(&mut tui, 100, 24);
    for expected in [
        "Choose a project",
        "Analyze this folder",
        "Settings",
        "Quit",
    ] {
        assert!(
            screen.contains(expected),
            "missing `{expected}` in:\n{screen}"
        );
    }
}

#[test]
fn the_menu_opens_the_browser_and_the_browser_goes_back() {
    let mut tui = menu_tui();
    draw_tui(&mut tui, 100, 24);
    tui.update(Msg::Key(KeyCode::Enter));
    assert!(matches!(tui.screen, Screen::Browse(_)));
    // Leaving the browser returns to the menu instead of quitting.
    tui.update(Msg::Key(KeyCode::Esc));
    assert!(matches!(tui.screen, Screen::Menu(_)));
    assert!(!tui.should_quit());
}

#[test]
fn the_menu_switches_language_and_quits() {
    let mut tui = menu_tui();
    tui.update(Msg::Key(KeyCode::Char('L')));
    assert!(draw_tui(&mut tui, 100, 24).contains("Escolher um projeto"));
    tui.update(Msg::Key(KeyCode::Char('q')));
    assert!(tui.should_quit());
}

#[test]
fn settings_change_the_language_and_the_logo_and_ask_to_be_saved() {
    let mut tui = menu_tui();
    draw_tui(&mut tui, 100, 24);
    // Third item of the menu.
    tui.update(Msg::Key(KeyCode::Char('s')));
    assert!(matches!(tui.screen, Screen::Settings(_)));
    let screen = draw_tui(&mut tui, 100, 24);
    for expected in ["Language", "English", "Logo", "Planet"] {
        assert!(screen.contains(expected), "missing `{expected}`:\n{screen}");
    }

    // Language: switches and asks to be remembered.
    tui.update(Msg::Key(KeyCode::Enter));
    assert!(draw_tui(&mut tui, 100, 24).contains("Idioma"));
    assert_eq!(
        tui.drain_commands(),
        vec![Cmd::Save {
            lang: Lang::PtBr,
            logo: Logo::Planet
        }]
    );

    // Logo: the next ones, then back around to the first.
    tui.update(Msg::Key(KeyCode::Down));
    tui.update(Msg::Key(KeyCode::Right));
    tui.drain_commands();
    tui.update(Msg::Key(KeyCode::Right));
    assert!(draw_tui(&mut tui, 100, 24).contains("Chave"));
    assert_eq!(
        tui.drain_commands(),
        vec![Cmd::Save {
            lang: Lang::PtBr,
            logo: Logo::Key
        }]
    );
    tui.update(Msg::Key(KeyCode::Right));
    assert_eq!(tui.logo, Logo::Planet);

    // Back to the menu, which now shows the chosen logo.
    tui.update(Msg::Key(KeyCode::Esc));
    let Screen::Menu(menu) = &tui.screen else {
        panic!("not on the menu")
    };
    assert_eq!(menu.logo, Logo::Planet);
}

#[test]
fn the_language_key_asks_to_be_saved_from_any_screen() {
    let mut tui = menu_tui();
    tui.update(Msg::Key(KeyCode::Char('L')));
    assert_eq!(
        tui.drain_commands(),
        vec![Cmd::Save {
            lang: Lang::PtBr,
            logo: Logo::Planet
        }]
    );
}

#[test]
fn the_logo_can_be_turned_with_the_mouse_on_the_menu() {
    let mut tui = menu_tui();
    tui.set_logo(Logo::Lock);
    draw_tui(&mut tui, 100, 24);
    let Screen::Menu(menu) = &tui.screen else {
        unreachable!()
    };
    let at = menu.logo_area;
    let mouse = |tui: &mut Tui, kind, column| {
        tui.update(Msg::Mouse {
            kind,
            column,
            row: at.y + 3,
        })
    };
    mouse(&mut tui, MouseEventKind::Down(MouseButton::Left), at.x + 20);
    mouse(&mut tui, MouseEventKind::Drag(MouseButton::Left), at.x + 30);
    mouse(&mut tui, MouseEventKind::Up(MouseButton::Left), at.x + 30);
    let Screen::Menu(menu) = &tui.screen else {
        unreachable!()
    };
    assert!(menu.spin.turn.0 > 0.5, "{:?}", menu.spin.turn);
}

#[test]
fn the_menu_can_be_clicked() {
    let mut tui = menu_tui();
    draw_tui(&mut tui, 100, 24);
    let Screen::Menu(menu) = &tui.screen else {
        unreachable!()
    };
    let list = menu.list_area;
    let click = |tui: &mut Tui, row: u16| {
        tui.update(Msg::Mouse {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: list.x + 3,
            row,
        })
    };
    // The first click selects the last item, the second one runs it.
    click(&mut tui, list.y + 5);
    assert!(!tui.should_quit());
    click(&mut tui, list.y + 5);
    assert!(tui.should_quit());
}

#[test]
fn results_go_back_to_the_menu_with_m() {
    let mut tui = menu_tui();
    tui.screen = Screen::Results(Box::new(app()));
    tui.update(Msg::Key(KeyCode::Char('m')));
    assert!(matches!(tui.screen, Screen::Menu(_)));
}

#[test]
fn the_browser_colors_node_projects_and_adds_icons_with_a_nerd_font() {
    let tree = TempTree::new();
    let mut tui = Tui::start(None, false, Confidence::Low, Lang::En);
    tui.screen = Screen::Browse(Browser::new(tree.0.clone()));
    let mut terminal = Terminal::new(TestBackend::new(110, 22)).unwrap();

    let colors_of = |terminal: &Terminal<TestBackend>, text: &str| {
        let buffer = terminal.backend().buffer();
        let screen = screen(buffer);
        let row = screen
            .lines()
            .position(|l| l.contains(text))
            .unwrap_or_else(|| panic!("no `{text}` in:\n{screen}"));
        let column = screen.lines().nth(row).unwrap().find(text).unwrap();
        let column = screen.lines().nth(row).unwrap()[..column].chars().count();
        buffer[(column as u16, row as u16)].style().fg
    };

    // The label is Node green with or without the font; the icon needs it.
    ui::set_nerd_font(false);
    terminal.draw(|frame| tui.render(frame)).unwrap();
    assert_eq!(colors_of(&terminal, "Node project"), Some(ui::NODE));
    assert!(!screen(terminal.backend().buffer()).contains('\u{e718}'));

    ui::set_nerd_font(true);
    terminal.draw(|frame| tui.render(frame)).unwrap();
    let with_icons = screen(terminal.backend().buffer());
    ui::set_nerd_font(false);
    assert!(with_icons.contains('\u{e718}'), "{with_icons}");
    assert!(with_icons.contains('\u{e702}'), "{with_icons}");
    assert!(with_icons.contains('\u{f07b}'), "{with_icons}");
}

#[test]
fn the_menu_opens_the_scheduled_scans_and_a_plan_is_saved() {
    use store::schedule::Repeat;
    let mut tui = menu_tui();
    tui.update(Msg::Key(KeyCode::Char('c')));
    assert!(matches!(tui.screen, Screen::Planner(_)));
    draw_tui(&mut tui, 100, 24);

    tui.update(Msg::Key(KeyCode::Char('n')));
    // Replace the suggested time with one typed by hand.
    for _ in 0..5 {
        tui.update(Msg::Key(KeyCode::Backspace));
    }
    for c in "08:15".chars() {
        tui.update(Msg::Key(KeyCode::Char(c)));
    }
    tui.update(Msg::Key(KeyCode::Enter));

    assert_eq!(tui.schedules.items.len(), 1);
    assert_eq!(tui.schedules.items[0].repeat, Repeat::Once);
    assert!(
        tui.drain_commands()
            .iter()
            .any(|c| matches!(c, Cmd::SaveSchedules(s) if s.items.len() == 1))
    );

    // The plan is listed, and can be dropped again.
    let drawn = draw_tui(&mut tui, 100, 24);
    assert!(drawn.contains("08:15"), "{drawn}");
    tui.update(Msg::Key(KeyCode::Char('d')));
    assert!(tui.schedules.items.is_empty());
    tui.update(Msg::Key(KeyCode::Esc));
    assert!(matches!(tui.screen, Screen::Menu(_)));
}

#[test]
fn a_scan_whose_time_came_is_started_once_and_moved_forward() {
    use store::schedule::Repeat;
    let mut tui = menu_tui();
    let path = std::env::temp_dir();
    tui.schedules.add(&path, 100, Repeat::Daily);
    tui.schedules.add(&path, 200, Repeat::Once);
    tui.run_due(300);
    let cmds = tui.drain_commands();
    let scans = cmds
        .iter()
        .filter(|c| matches!(c, Cmd::ScheduledScan { .. }))
        .count();
    assert_eq!(scans, 2);
    // The one-off is gone and the daily one moved past `now`.
    assert_eq!(tui.schedules.items.len(), 1);
    assert!(tui.schedules.items[0].at > 300);
    tui.run_due(300);
    assert!(tui.drain_commands().is_empty());
}

/// A saved scan of the sample project, as the history would give it back.
fn saved_scan(
    taken_at: u64,
    trigger: Option<store::snapshot::Trigger>,
) -> store::snapshot::Snapshot {
    use store::snapshot::{Snapshot, Trigger};
    let path = sample().canonicalize().unwrap();
    let analysis = analyze_directory(&path, Lang::En);
    let mut snapshot =
        Snapshot::from_analysis(&path, &analysis, Lang::En, taken_at, Trigger::Manual);
    snapshot.trigger = trigger;
    snapshot
}

fn entry_of(snapshot: &store::snapshot::Snapshot) -> store::snapshot::Entry {
    store::snapshot::Entry {
        path: snapshot.path.clone(),
        taken_at: snapshot.taken_at,
        trigger: snapshot.trigger,
        summary: snapshot.summary,
    }
}

#[test]
fn a_saved_scan_opens_from_the_history_and_esc_goes_back_to_it() {
    use store::snapshot::Trigger;
    let scans = [
        saved_scan(1_798_681_470, Some(Trigger::Scheduled)),
        saved_scan(1_798_674_205, Some(Trigger::Manual)),
        saved_scan(1_797_125_100, None),
    ];
    let entries: Vec<_> = scans.iter().map(entry_of).collect();
    let mut tui = menu_tui();
    tui.update(Msg::Key(KeyCode::Char('h')));
    assert_eq!(tui.drain_commands(), [Cmd::LoadHistory]);
    assert!(draw_tui(&mut tui, 100, 24).contains("Loading"));

    tui.update(Msg::HistoryLoaded(entries.clone()));
    let drawn = draw_tui(&mut tui, 100, 24);
    for expected in ["Scheduled", "Manual", "—", "node-shop", "HIGH"] {
        assert!(
            drawn.contains(expected),
            "missing `{expected}` in:\n{drawn}"
        );
    }

    tui.update(Msg::Key(KeyCode::Down));
    tui.update(Msg::Key(KeyCode::Enter));
    let path = scans[1].path.clone();
    let taken_at = scans[1].taken_at;
    assert_eq!(tui.drain_commands(), [Cmd::OpenSnapshot { path, taken_at }]);
    tui.update(Msg::SnapshotOpened(Ok(Box::new(scans[1].clone()))));
    let drawn = draw_tui(&mut tui, 160, 30);
    assert!(drawn.contains("scan of 20"), "{drawn}");
    assert!(drawn.contains("· manual"), "{drawn}");
    assert!(!drawn.contains("knowledge base"), "{drawn}");
    let Screen::Results(app) = &tui.screen else {
        panic!("expected the results")
    };
    assert_eq!(app.file_count, scans[1].summary.files);
    assert_eq!(app.visible().len(), scans[1].findings.len());
    // Looking at a saved scan does not save it again.
    assert!(tui.drain_commands().is_empty());

    tui.update(Msg::Key(KeyCode::Esc));
    assert_eq!(tui.drain_commands(), [Cmd::LoadHistory]);
    tui.update(Msg::HistoryLoaded(entries));
    let Screen::History(history) = &tui.screen else {
        panic!("expected the history")
    };
    assert_eq!(history.selected, 1);
}

#[test]
fn the_history_speaks_portuguese_and_translates_the_saved_advice() {
    use store::snapshot::Trigger;
    let scan = saved_scan(1_798_681_470, Some(Trigger::Scheduled));
    let mut tui = menu_tui();
    tui.update(Msg::Key(KeyCode::Char('h')));
    tui.update(Msg::Key(KeyCode::Char('L')));
    tui.update(Msg::HistoryLoaded(vec![entry_of(&scan)]));
    let drawn = draw_tui(&mut tui, 100, 24);
    assert!(drawn.contains("Agendado"), "{drawn}");
    tui.update(Msg::SnapshotOpened(Ok(Box::new(scan))));
    let drawn = draw_tui(&mut tui, 160, 30);
    assert!(drawn.contains("· agendado"), "{drawn}");
    let Screen::Results(app) = &tui.screen else {
        panic!("expected the results")
    };
    assert!(app.visible().iter().any(|a| {
        a.explanation.contains("colher agora") || a.advice.iter().any(|t| t.contains("híbrido"))
    }));
}

#[test]
fn a_saved_scan_that_is_gone_is_reported_and_a_late_one_is_ignored() {
    let mut tui = menu_tui();
    tui.update(Msg::Key(KeyCode::Char('h')));
    tui.drain_commands();
    tui.update(Msg::HistoryLoaded(vec![]));
    assert!(draw_tui(&mut tui, 100, 24).contains("No scans saved yet"));
    // Saved in another format: it stays in the list.
    tui.update(Msg::SnapshotOpened(Err(NotOpened::Unreadable)));
    assert!(draw_tui(&mut tui, 100, 24).contains("another version of agentq"));
    assert!(tui.drain_commands().is_empty());
    tui.update(Msg::SnapshotOpened(Err(NotOpened::Gone)));
    assert!(draw_tui(&mut tui, 100, 24).contains("no longer saved"));
    assert_eq!(tui.drain_commands(), [Cmd::LoadHistory]);

    tui.update(Msg::Key(KeyCode::Esc));
    tui.update(Msg::SnapshotOpened(Ok(Box::new(saved_scan(5, None)))));
    tui.update(Msg::HistoryLoaded(vec![]));
    assert!(matches!(tui.screen, Screen::Menu(_)));
}

#[test]
fn a_finished_scan_is_saved_as_manual_and_a_cancelled_one_is_not() {
    use store::snapshot::Trigger;
    let finish = |tui: &mut Tui| {
        let Some(Cmd::Scan { id, path, lang }) = tui.drain_commands().into_iter().next() else {
            panic!("expected a scan")
        };
        (id, path.clone(), lang, analyze_directory(&path, lang))
    };
    let mut tui = Tui::start(Some(&sample()), false, Confidence::Low, Lang::En);
    let (id, path, lang, analysis) = finish(&mut tui);
    let uses = analysis.assessments.len();
    tui.update(Msg::Scanned {
        id,
        path,
        lang,
        analysis,
    });
    let commands = tui.drain_commands();
    let [Cmd::SaveSnapshot(saved)] = commands.as_slice() else {
        panic!("expected one save, got {commands:?}")
    };
    assert_eq!(saved.trigger, Some(Trigger::Manual));
    // The history files a project under its absolute path.
    assert_eq!(saved.path, sample().canonicalize().unwrap());
    assert_eq!(saved.findings.len(), uses);

    // Scanning again is saved too, unless it is cancelled.
    tui.update(Msg::Key(KeyCode::Char('r')));
    let (id, path, lang, analysis) = finish(&mut tui);
    tui.update(Msg::Key(KeyCode::Esc));
    tui.update(Msg::Scanned {
        id,
        path,
        lang,
        analysis,
    });
    assert!(tui.drain_commands().is_empty());
}

#[test]
fn a_saved_scan_of_a_folder_that_is_gone_cannot_be_scanned_again() {
    let mut scan = saved_scan(5, None);
    scan.path = "/no/such/folder".into();
    let mut tui = menu_tui();
    tui.update(Msg::Key(KeyCode::Char('h')));
    tui.update(Msg::SnapshotOpened(Ok(Box::new(scan))));
    tui.drain_commands();
    tui.update(Msg::Key(KeyCode::Char('r')));
    assert!(tui.drain_commands().is_empty());
    assert!(!tui.is_busy());
    assert!(draw_tui(&mut tui, 160, 30).contains("That folder does not exist"));
}

#[test]
fn a_scheduled_scan_of_a_folder_that_is_gone_is_skipped() {
    let (tx, rx) = std::sync::mpsc::channel();
    perform(
        Cmd::ScheduledScan {
            path: "/no/such/folder".into(),
            lang: Lang::En,
        },
        &tx,
        ScanOptions::default(),
    );
    let msg = rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("an answer");
    let mut tui = menu_tui();
    tui.update(Msg::Key(KeyCode::Char('h')));
    tui.drain_commands();
    tui.update(msg);
    assert!(draw_tui(&mut tui, 100, 24).contains("skipped"));
    assert_eq!(tui.drain_commands(), [Cmd::LoadHistory]);
}

#[test]
fn finding_nothing_says_what_was_not_analyzed() {
    use store::snapshot::{Snapshot, Trigger};
    let files = || {
        let languages = [
            Language::Rust,
            Language::Rust,
            Language::CSharp,
            Language::Php,
            Language::Shell,
        ];
        languages.map(|l| ("a".into(), l)).to_vec()
    };
    let analysis = || Analysis {
        manifests: vec![],
        files: files(),
        assessments: vec![],
        unassessed: vec![],
        unreadable: vec![],
    };
    let path = std::path::Path::new("project");
    let mut scanned = app_with(vec![]);
    scanned.replace(analysis());
    let saved = Snapshot::from_analysis(path, &analysis(), Lang::En, 1, Trigger::Manual);
    let opened = App::from_snapshot(saved, "2026-11".into(), false, Confidence::Low, Lang::En);
    for mut app in [scanned, opened] {
        for tab in [Tab::Overview, Tab::Findings] {
            app.tab = tab;
            let screen = draw(&mut app, 160, 32);
            assert!(
                screen.contains("5 of 5 source file(s) not analyzed"),
                "{screen}"
            );
        }
        app.tab = Tab::Overview;
        // Nothing is cut on a small terminal.
        assert!(draw(&mut app, 80, 24).contains("more"));
    }

    // Everything was analyzed: there is nothing to add.
    let mut app = app_with(vec![]);
    app.replace(Analysis {
        files: vec![("a.py".into(), Language::Python)],
        ..analysis()
    });
    assert!(!draw(&mut app, 160, 32).contains("not analyzed"));
}
