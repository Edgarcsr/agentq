//! Interactive terminal interface to browse the findings of an analysis.
//!
//! It follows the architecture of [Bubble Tea](https://github.com/charmbracelet/bubbletea),
//! itself taken from Elm:
//!
//! - [`Tui`] is the model, the whole state of the interface.
//! - [`Msg`] is anything that happened: a key, a mouse event, a tick of the
//!   clock, a finished scan.
//! - [`Tui::update`] is the only place the state changes. It takes a message
//!   and may ask for work by leaving [`Cmd`]s in an outbox.
//! - [`Tui::render`] draws the model and changes nothing else.
//! - The runtime in [`run`] reads input, performs the commands on background
//!   threads and feeds their results back as messages, so a slow scan never
//!   freezes the screen.

mod app;
mod browser;
mod history;
mod loading;
mod logo;
mod menu;
mod overview;
mod planner;
mod settings;
mod ui;

pub use app::{App, Command, Counts, Tab};
pub use browser::Browser;
pub use ui::set_nerd_font;

use browser::Action;
use engine::analysis::{Analysis, analyze_directory_using};
use engine::finding::Confidence;
use engine::i18n::{Lang, fill};
use engine::knowledge::KnowledgeBase;
use engine::mosca::Mosca;
use history::{Action as HistoryAction, History};
use logo::Logo;
use menu::{Action as MenuAction, Menu};
use planner::{Action as PlannerAction, Planner};
use ratatui::DefaultTerminal;
use ratatui::Frame;
use ratatui::crossterm::event::{
    self, DisableMouseCapture, EnableMouseCapture, Event, KeyCode, KeyEventKind, KeyModifiers,
    MouseEventKind,
};
use ratatui::crossterm::execute;
use settings::{Action as SettingsAction, SettingsScreen};
use std::io::{self, IsTerminal};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::mpsc::{self, Sender};
use std::thread;
use std::time::{Duration, Instant};
use store::config::Settings;
use store::recents::Recents;
use store::schedule::Schedules;
use store::snapshot::{Entry, Snapshot, Trigger};

/// Something that happened.
pub enum Msg {
    Key(KeyCode),
    Mouse {
        kind: MouseEventKind,
        column: u16,
        row: u16,
    },
    /// The user asked to leave from anywhere (Ctrl-C).
    Quit,
    /// Time passed while something was running; the spinner moves on.
    Tick,
    /// A background scan finished.
    Scanned {
        id: u64,
        path: PathBuf,
        /// The language the advice was written in.
        lang: Lang,
        analysis: Analysis,
    },
    /// A scheduled scan finished; its numbers are already in the history.
    ScheduledDone {
        path: PathBuf,
        /// `None` when the folder is gone and nothing was scanned.
        uses: Option<usize>,
    },
    /// The list of saved scans was read.
    HistoryLoaded(Vec<Entry>),
    /// The saved scan the user asked for, or why it could not be opened.
    SnapshotOpened(Result<Box<Snapshot>, NotOpened>),
}

/// Why a saved scan could not be opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotOpened {
    /// Its file was deleted since the list was read.
    Gone,
    /// Its file is there, in a format this version does not read.
    Unreadable,
}

/// Work the runtime must do for the interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cmd {
    /// Remember the language and the logo for the next run.
    Save { lang: Lang, logo: Logo },
    /// Analyze a folder in the background and report back with [`Msg::Scanned`].
    Scan { id: u64, path: PathBuf, lang: Lang },
    /// Remember the scheduled scans for the next run (and for the desktop app).
    SaveSchedules(Schedules),
    /// Analyze a folder whose scheduled time came, without leaving the screen,
    /// and record how it went in the history.
    ScheduledScan { path: PathBuf, lang: Lang },
    /// Keep a scan the user ran in the history.
    SaveSnapshot(Box<Snapshot>),
    /// Read the list of saved scans; answered by [`Msg::HistoryLoaded`].
    LoadHistory,
    /// Read one saved scan; answered by [`Msg::SnapshotOpened`].
    OpenSnapshot { path: PathBuf, taken_at: u64 },
}

/// The screen being shown.
enum Screen {
    /// The main menu.
    Menu(Menu),
    /// The language and the logo.
    Settings(SettingsScreen),
    /// The scans planned for later.
    Planner(Planner),
    /// The scans made before.
    History(History),
    /// Choosing the project to analyze.
    Browse(Browser),
    /// Waiting for the analysis of a folder.
    Loading(PathBuf),
    /// Looking at the findings of a project.
    Results(Box<App>),
}

/// The whole interface: which screen is up and the settings carried between them.
pub struct Tui {
    screen: Screen,
    hide_safe: bool,
    min_confidence: Confidence,
    lang: Lang,
    logo: Logo,
    quit: bool,
    spinner: usize,
    next_scan: u64,
    schedules: Schedules,
    /// The scan whose result is still wanted; older ones are ignored.
    pending: Option<u64>,
    /// Commands left by [`Tui::update`] for the runtime.
    outbox: Vec<Cmd>,
}

impl Tui {
    /// Starts by analyzing `start`, or on the folder browser when there is none.
    pub fn start(
        start: Option<&Path>,
        hide_safe: bool,
        min_confidence: Confidence,
        lang: Lang,
    ) -> Tui {
        let mut tui = Tui {
            screen: Screen::Menu(Menu::new(Logo::default())),
            hide_safe,
            min_confidence,
            lang,
            logo: Logo::default(),
            quit: false,
            spinner: 0,
            next_scan: 0,
            schedules: Schedules::default(),
            pending: None,
            outbox: Vec::new(),
        };
        if let Some(path) = start {
            tui.scan(path.to_path_buf(), false);
        }
        tui
    }

    /// Chooses the logo, on the menu too if it is up.
    pub fn set_logo(&mut self, logo: Logo) {
        self.logo = logo;
        if let Screen::Menu(menu) = &mut self.screen {
            menu.logo = logo;
        }
    }

    /// Loads the scans planned for later; the runtime does this at startup.
    pub fn set_schedules(&mut self, schedules: Schedules) {
        self.schedules = schedules;
    }

    /// Starts the scheduled scans whose time has come.
    fn run_due(&mut self, now: u64) {
        let due = self.schedules.due(now);
        if due.is_empty() {
            return;
        }
        for item in due {
            self.schedules.completed(item.id, now);
            self.outbox.push(Cmd::ScheduledScan {
                path: item.path,
                lang: self.lang,
            });
        }
        self.outbox.push(Cmd::SaveSchedules(self.schedules.clone()));
    }

    /// Asks the runtime to remember the language and the logo.
    fn save(&mut self) {
        self.outbox.push(Cmd::Save {
            lang: self.lang,
            logo: self.logo,
        });
    }

    pub fn should_quit(&self) -> bool {
        self.quit
    }

    /// Whether something is running in the background.
    pub fn is_busy(&self) -> bool {
        self.pending.is_some()
    }

    /// Whether the screen moves by itself and needs frequent redraws.
    pub fn is_animated(&self) -> bool {
        matches!(
            self.screen,
            Screen::Menu(_) | Screen::Settings(_) | Screen::Planner(_) | Screen::History(_)
        ) || self.is_busy()
    }

    /// Takes the commands the last updates asked for.
    pub fn drain_commands(&mut self) -> Vec<Cmd> {
        std::mem::take(&mut self.outbox)
    }

    /// Applies a message to the state.
    pub fn update(&mut self, msg: Msg) {
        match msg {
            Msg::Key(code) => self.on_key(code),
            Msg::Mouse { kind, column, row } => self.on_mouse(kind, column, row),
            Msg::Quit => self.quit = true,
            Msg::Tick => {
                self.spinner = self.spinner.wrapping_add(1);
                match &mut self.screen {
                    Screen::Menu(menu) => menu.tick(),
                    Screen::Settings(settings) => settings.tick(),
                    _ => {}
                }
                // Only the screens that tick on their own look at the clock.
                if matches!(
                    self.screen,
                    Screen::Menu(_) | Screen::Planner(_) | Screen::History(_)
                ) {
                    self.run_due(unix_now());
                }
            }
            Msg::Scanned {
                id,
                path,
                lang,
                analysis,
            } => self.on_scanned(id, path, lang, analysis),
            Msg::ScheduledDone { path, uses } => {
                let project = store::recents::project_name(&path);
                let t = self.lang.t();
                let notice = match uses {
                    Some(uses) => fill(t.sched_ran, &[("project", &project), ("uses", &uses)]),
                    None => fill(t.sched_skipped, &[("project", &project)]),
                };
                match &mut self.screen {
                    Screen::Planner(planner) => planner.notice = Some(notice),
                    Screen::History(history) => {
                        history.notice = Some(notice);
                        self.outbox.push(Cmd::LoadHistory);
                    }
                    _ => {}
                }
            }
            Msg::HistoryLoaded(entries) => {
                if let Screen::History(history) = &mut self.screen {
                    history.set_entries(entries);
                }
            }
            Msg::SnapshotOpened(snapshot) => self.on_snapshot(snapshot),
        }
    }

    /// Asks for an analysis of `path`. With `rescan` the current results stay
    /// on screen and are replaced when it finishes; otherwise a loading screen
    /// is shown.
    fn scan(&mut self, path: PathBuf, rescan: bool) {
        // The history files a project under its path, so there must be only
        // one way to write it, the same one the desktop app uses.
        let path = path.canonicalize().unwrap_or(path);
        self.next_scan += 1;
        let id = self.next_scan;
        self.pending = Some(id);
        match &mut self.screen {
            Screen::Results(app) if rescan => app.scanning = true,
            _ => self.screen = Screen::Loading(path.clone()),
        }
        self.outbox.push(Cmd::Scan {
            id,
            path,
            lang: self.lang,
        });
    }

    fn on_scanned(&mut self, id: u64, path: PathBuf, scanned_in: Lang, analysis: Analysis) {
        if self.pending != Some(id) {
            return; // cancelled, or superseded by a newer scan
        }
        self.pending = None;
        // Only a scan that was waited for is kept: a cancelled one is not.
        let snapshot =
            Snapshot::from_analysis(&path, &analysis, scanned_in, unix_now(), Trigger::Manual);
        self.outbox.push(Cmd::SaveSnapshot(Box::new(snapshot)));
        if let Screen::Results(app) = &mut self.screen
            && app.scanning
        {
            app.scanning = false;
            app.replace(analysis);
            // The language may have been switched while it was running.
            app.set_lang(self.lang);
            return;
        }
        let mut app = App::new(
            path.display().to_string(),
            analysis,
            KnowledgeBase::embedded().version.clone(),
            self.hide_safe,
            self.min_confidence,
            scanned_in,
        );
        app.set_lang(self.lang);
        self.screen = Screen::Results(Box::new(app));
    }

    /// Goes back to choosing a project, on the folder that holds the current one.
    fn open_browser(&mut self, current: &Path) {
        self.pending = None;
        let parent = current.parent().filter(|p| !p.as_os_str().is_empty());
        let mut browser = Browser::new(parent.unwrap_or(current).to_path_buf());
        // Matching needs the same absolute form the browser lists.
        if let Ok(absolute) = std::fs::canonicalize(current) {
            browser.select_path(&absolute);
        }
        self.screen = Screen::Browse(browser);
    }

    /// Goes back to the main menu, dropping whatever was running.
    fn open_menu(&mut self) {
        self.pending = None;
        self.screen = Screen::Menu(Menu::new(self.logo));
    }

    /// Shows the saved scans, on `focus` when coming back from it.
    fn open_history(&mut self, focus: Option<(PathBuf, u64)>) {
        self.pending = None;
        self.screen = Screen::History(History::new(focus));
        self.outbox.push(Cmd::LoadHistory);
    }

    /// Shows a saved scan, unless the user has left the history meanwhile.
    fn on_snapshot(&mut self, snapshot: Result<Box<Snapshot>, NotOpened>) {
        let Screen::History(history) = &mut self.screen else {
            return;
        };
        let snapshot = match snapshot {
            Ok(snapshot) => snapshot,
            Err(NotOpened::Unreadable) => {
                history.notice = Some(self.lang.t().hist_unreadable.to_string());
                return;
            }
            Err(NotOpened::Gone) => {
                history.notice = Some(self.lang.t().hist_gone.to_string());
                self.outbox.push(Cmd::LoadHistory);
                return;
            }
        };
        self.screen = Screen::Results(Box::new(App::from_snapshot(
            *snapshot,
            KnowledgeBase::embedded().version.clone(),
            self.hide_safe,
            self.min_confidence,
            self.lang,
        )));
    }

    fn on_history(&mut self, action: Option<HistoryAction>) {
        match action {
            Some(HistoryAction::Back) => self.open_menu(),
            Some(HistoryAction::Open { path, taken_at }) => {
                self.outbox.push(Cmd::OpenSnapshot { path, taken_at });
            }
            None => {}
        }
    }

    fn here() -> PathBuf {
        std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
    }

    fn on_menu(&mut self, action: Option<MenuAction>) {
        match action {
            Some(MenuAction::Browse) => self.screen = Screen::Browse(Browser::new(Tui::here())),
            Some(MenuAction::AnalyzeHere) => self.scan(Tui::here(), false),
            Some(MenuAction::Schedule) => self.screen = Screen::Planner(Planner::new()),
            Some(MenuAction::History) => self.open_history(None),
            Some(MenuAction::Settings) => self.screen = Screen::Settings(SettingsScreen::new()),
            Some(MenuAction::SwitchLanguage) => self.lang = self.lang.other(),
            Some(MenuAction::Quit) => self.quit = true,
            None => {}
        }
    }

    /// Applies what the settings screen asked for and remembers it.
    fn on_settings(&mut self, action: Option<SettingsAction>) {
        match action {
            Some(SettingsAction::Back) => self.open_menu(),
            Some(SettingsAction::Language) => self.lang = self.lang.other(),
            Some(SettingsAction::Logo { back }) => {
                self.logo = self.logo.step(back);
                self.save();
            }
            None => {}
        }
    }

    /// Applies what the scheduled scans screen asked for and remembers it.
    fn on_planner(&mut self, action: Option<PlannerAction>) {
        match action {
            Some(PlannerAction::Back) => self.open_menu(),
            Some(PlannerAction::Add { path, at, repeat }) => {
                self.schedules.add(&path, at, repeat);
                if let Screen::Planner(planner) = &mut self.screen {
                    planner.notice = Some(planner::added_message(self.lang, at));
                }
                self.outbox.push(Cmd::SaveSchedules(self.schedules.clone()));
            }
            Some(PlannerAction::Cancel(id)) => {
                self.schedules.cancel(id);
                if let Screen::Planner(planner) = &mut self.screen {
                    planner.notice = Some(self.lang.t().sched_removed.to_string());
                }
                self.outbox.push(Cmd::SaveSchedules(self.schedules.clone()));
            }
            None => {}
        }
    }

    /// Any language switch, from any screen, is remembered.
    fn on_key(&mut self, code: KeyCode) {
        let before = self.lang;
        self.handle_key(code);
        let settings_changed_it = self
            .outbox
            .iter()
            .any(|cmd| matches!(cmd, Cmd::Save { .. }));
        if self.lang != before && !settings_changed_it {
            self.save();
        }
    }

    fn handle_key(&mut self, code: KeyCode) {
        match &mut self.screen {
            Screen::Planner(planner) => {
                let editing = planner.is_editing();
                let action =
                    planner.handle_key(code, &self.schedules, &Tui::here().display().to_string());
                // Typing into the form must not trigger the shortcuts below.
                if !editing && code == KeyCode::Char('L') {
                    self.lang = self.lang.other();
                }
                self.on_planner(action);
            }
            Screen::History(_) if code == KeyCode::Char('L') => self.lang = self.lang.other(),
            Screen::History(history) => {
                let action = history.handle_key(code);
                self.on_history(action);
            }
            Screen::Settings(settings) => {
                let action = settings.handle_key(code);
                self.on_settings(action);
            }
            Screen::Menu(menu) => {
                let action = menu.handle_key(code);
                self.on_menu(action);
            }
            Screen::Browse(_) if code == KeyCode::Char('L') => self.lang = self.lang.other(),
            Screen::Browse(browser) => match browser.handle_key(code) {
                Some(Action::Analyze(path)) => self.scan(path, false),
                Some(Action::Back) => self.open_menu(),
                None => {}
            },
            Screen::Loading(path) => {
                let path = path.clone();
                match code {
                    KeyCode::Esc => self.open_browser(&path),
                    KeyCode::Char('m') => self.open_menu(),
                    KeyCode::Char('q') => self.open_menu(),
                    KeyCode::Char('L') => self.lang = self.lang.other(),
                    _ => {}
                }
            }
            Screen::Results(app) => {
                let command = app.handle_key(code);
                // The language can be switched from the results.
                self.lang = app.lang;
                if app.should_quit {
                    self.quit = true;
                    return;
                }
                let root = PathBuf::from(&app.root);
                let saved = app.saved;
                match command {
                    // Scanning a folder that is gone would find nothing and
                    // keep that as its latest scan.
                    Some(Command::Rescan) if !root.is_dir() => {
                        app.status = Some(self.lang.t().sched_bad_path.to_string());
                    }
                    Some(Command::Rescan) if !app.scanning => self.scan(root, true),
                    Some(Command::OpenBrowser) => self.open_browser(&root),
                    Some(Command::OpenMenu) => self.open_menu(),
                    Some(Command::OpenHistory) => {
                        self.open_history(saved.map(|(at, _)| (root, at)));
                    }
                    _ => {}
                }
            }
        }
    }

    fn on_mouse(&mut self, kind: MouseEventKind, column: u16, row: u16) {
        match &mut self.screen {
            Screen::Settings(settings) => {
                let action = settings.handle_mouse(kind, column, row, self.logo);
                self.on_settings(action);
            }
            Screen::Menu(menu) => {
                let action = menu.handle_mouse(kind, column, row);
                self.on_menu(action);
            }
            Screen::Browse(browser) => match browser.handle_mouse(kind, column, row) {
                Some(Action::Analyze(path)) => self.scan(path, false),
                Some(Action::Back) => self.open_menu(),
                None => {}
            },
            Screen::History(history) => {
                let action = history.handle_mouse(kind, column, row);
                self.on_history(action);
            }
            Screen::Planner(_) | Screen::Loading(_) => {}
            Screen::Results(app) => app.handle_mouse(kind, column, row),
        }
    }

    pub fn render(&mut self, frame: &mut Frame) {
        match &mut self.screen {
            Screen::Menu(menu) => {
                let here = Tui::here().display().to_string();
                menu::render(frame, menu, self.lang, &here)
            }
            Screen::Settings(settings) => settings::render(frame, settings, self.lang, self.logo),
            Screen::Planner(planner) => planner::render(frame, planner, &self.schedules, self.lang),
            Screen::History(history) => history::render(frame, history, self.lang),
            Screen::Browse(browser) => browser::render(frame, browser, self.lang),
            Screen::Loading(path) => loading::render(frame, path, self.spinner, self.lang),
            Screen::Results(app) => {
                app.spinner = self.spinner;
                ui::render(frame, app)
            }
        }
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Keeps an analysis where the desktop app looks too: the analysis itself in
/// the history and its numbers in the list of projects.
fn record(snapshot: &Snapshot) {
    // Scans finish on their own threads, and the list is read, changed and
    // written back: two at once would lose one of the changes.
    static LOCK: Mutex<()> = Mutex::new(());
    let _guard = LOCK.lock();
    // Not being able to save is not worth interrupting the user for.
    let _ = snapshot.save();
    let mut recents = Recents::load();
    recents.touch(&snapshot.path);
    recents.record(&snapshot.path, snapshot.summary);
    let _ = recents.save();
}

/// How the scans the user asks for are made. It is chosen when the program
/// starts and never changes while it runs, so the runtime keeps it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ScanOptions {
    /// Look inside test folders and test files too.
    pub include_tests: bool,
    /// The years that decide the urgency.
    pub mosca: Mosca,
}

/// Does the work of a command, the slow ones on a background thread; the
/// result comes back through `tx` as a message.
fn perform(cmd: Cmd, tx: &Sender<Msg>, options: ScanOptions) {
    match cmd {
        Cmd::SaveSchedules(schedules) => {
            let _ = schedules.save();
        }
        Cmd::ScheduledScan { path, lang } => {
            let tx = tx.clone();
            thread::spawn(move || {
                let uses = path.is_dir().then(|| {
                    // The saved years and not the ones of this run: the same
                    // schedule must give the same result in the desktop app.
                    let mosca = Settings::load().mosca.unwrap_or_default();
                    let analysis = analyze_directory_using(&path, lang, false, &mosca);
                    record(&Snapshot::from_analysis(
                        &path,
                        &analysis,
                        lang,
                        unix_now(),
                        Trigger::Scheduled,
                    ));
                    analysis.assessments.len()
                });
                let _ = tx.send(Msg::ScheduledDone { path, uses });
            });
        }
        // Done here and now, so a history opened next already lists it.
        Cmd::SaveSnapshot(snapshot) => {
            if snapshot.path.is_dir() {
                record(&snapshot);
            }
        }
        Cmd::LoadHistory => {
            let tx = tx.clone();
            thread::spawn(move || {
                let _ = tx.send(Msg::HistoryLoaded(Snapshot::all_entries()));
            });
        }
        Cmd::OpenSnapshot { path, taken_at } => {
            let tx = tx.clone();
            thread::spawn(move || {
                let snapshot = match Snapshot::load_at(&path, taken_at) {
                    Some(snapshot) => Ok(Box::new(snapshot)),
                    None if Snapshot::versions(&path).contains(&taken_at) => {
                        Err(NotOpened::Unreadable)
                    }
                    None => Err(NotOpened::Gone),
                };
                let _ = tx.send(Msg::SnapshotOpened(snapshot));
            });
        }
        Cmd::Save { lang, logo } => {
            let mut settings = Settings::load();
            settings.language = Some(lang.code().to_string());
            settings.logo = Some(logo.name().to_string());
            // Not being able to save is not worth interrupting the user for.
            let _ = settings.save();
        }
        Cmd::Scan { id, path, lang } => {
            let tx = tx.clone();
            thread::spawn(move || {
                let ScanOptions {
                    include_tests,
                    mosca,
                } = options;
                let analysis = analyze_directory_using(&path, lang, include_tests, &mosca);
                // The receiver is gone when the interface has already quit.
                let _ = tx.send(Msg::Scanned {
                    id,
                    path,
                    lang,
                    analysis,
                });
            });
        }
    }
}

/// Runs the interface until the user quits.
///
/// With `start` it opens analyzing that project; without it, on a browser to
/// pick the project. `options` applies to every scan the user asks for, but not
/// to the scheduled ones, which follow the saved settings.
pub fn run(
    start: Option<&Path>,
    hide_safe: bool,
    min_confidence: Confidence,
    lang: Lang,
    options: ScanOptions,
) -> io::Result<()> {
    if !io::stdout().is_terminal() {
        return Err(io::Error::other(lang.t().needs_terminal));
    }
    let mut tui = Tui::start(start, hide_safe, min_confidence, lang);
    tui.set_logo(Logo::resolve(Settings::load().logo.as_deref()));
    tui.set_schedules(Schedules::load());
    let mut terminal = ratatui::try_init()?;
    // Turn mouse reporting off again even if the program panics.
    let previous_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = execute!(io::stdout(), DisableMouseCapture);
        previous_hook(info);
    }));
    let result = execute!(io::stdout(), EnableMouseCapture)
        .and_then(|()| event_loop(&mut terminal, &mut tui, options));
    let _ = execute!(io::stdout(), DisableMouseCapture);
    ratatui::restore();
    result
}

/// How long to wait for input while something runs, so the spinner keeps moving.
const BUSY_POLL: Duration = Duration::from_millis(80);
/// How long to wait for input when nothing runs.
const IDLE_POLL: Duration = Duration::from_millis(250);
/// Time between frames of an animated screen (about 30 per second).
const FRAME: Duration = Duration::from_millis(33);

fn event_loop(
    terminal: &mut DefaultTerminal,
    tui: &mut Tui,
    options: ScanOptions,
) -> io::Result<()> {
    let (tx, rx) = mpsc::channel();
    let mut last_frame = Instant::now();
    while !tui.should_quit() {
        for cmd in tui.drain_commands() {
            perform(cmd, &tx, options);
        }
        terminal.draw(|frame| tui.render(frame))?;

        let animated = tui.is_animated();
        let wait = if animated {
            FRAME.saturating_sub(last_frame.elapsed())
        } else if tui.is_busy() {
            BUSY_POLL
        } else {
            IDLE_POLL
        };
        let mut had_input = false;
        if event::poll(wait)? {
            had_input = true;
            // Take everything that is waiting before drawing again: a moving
            // mouse sends hundreds of events a second and each one must not
            // cost a redraw.
            loop {
                // Resize and other events fall through and just trigger a redraw.
                match event::read()? {
                    Event::Key(key) if key.kind == KeyEventKind::Press => {
                        let ctrl_c = key.modifiers.contains(KeyModifiers::CONTROL)
                            && key.code == KeyCode::Char('c');
                        tui.update(if ctrl_c {
                            Msg::Quit
                        } else {
                            Msg::Key(key.code)
                        });
                    }
                    Event::Mouse(mouse) => tui.update(Msg::Mouse {
                        kind: mouse.kind,
                        column: mouse.column,
                        row: mouse.row,
                    }),
                    _ => {}
                }
                if !event::poll(Duration::ZERO)? {
                    break;
                }
            }
        }
        if animated {
            // The animation follows the clock, not the input.
            if last_frame.elapsed() >= FRAME {
                tui.update(Msg::Tick);
                last_frame = Instant::now();
            }
        } else if !had_input && tui.is_busy() {
            tui.update(Msg::Tick);
        }
        while let Ok(msg) = rx.try_recv() {
            tui.update(msg);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
