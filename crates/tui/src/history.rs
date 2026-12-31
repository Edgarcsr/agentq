//! The scan history screen: every analysis kept in `~/.agentq/history`, shared
//! with the desktop interface, newest first. Opening one shows what was found
//! back then, without scanning again.

use super::ui::{ACCENT, DIM, FG, MUTED, focused_panel, key_hints, row_bar, selected_symbol};
use chrono::{Local, TimeZone};
use engine::assess::Urgency;
use engine::i18n::Lang;
use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, MouseButton, MouseEventKind};
use ratatui::layout::{Constraint, Flex, Layout, Position, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{List, ListItem, ListState, Paragraph};
use std::path::PathBuf;
use store::recents::project_name;
use store::snapshot::{Entry, Trigger};

/// What the screen asks the application to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Back,
    /// Show the analysis of `path` made at `taken_at`.
    Open {
        path: PathBuf,
        taken_at: u64,
    },
}

#[derive(Default)]
pub struct History {
    /// `None` until the list has been read from the disk.
    entries: Option<Vec<Entry>>,
    pub selected: usize,
    /// The analysis to select once the list is there.
    focus: Option<(PathBuf, u64)>,
    list_state: ListState,
    /// The rows of the list, filled in by the renderer.
    pub list_area: Rect,
    /// The last thing that happened, shown under the list.
    pub notice: Option<String>,
}

impl History {
    /// Opens the screen, on the analysis `focus` when it is still there.
    pub fn new(focus: Option<(PathBuf, u64)>) -> History {
        History {
            focus,
            ..History::default()
        }
    }

    /// Shows a list just read, staying on the analysis that was selected.
    pub fn set_entries(&mut self, entries: Vec<Entry>) {
        let keep = self
            .focus
            .take()
            .or_else(|| self.current().map(|e| (e.path.clone(), e.taken_at)));
        let found = keep.and_then(|(path, at)| {
            entries
                .iter()
                .position(|e| e.path == path && e.taken_at == at)
        });
        self.entries = Some(entries);
        self.select(found.unwrap_or(self.selected));
    }

    fn rows(&self) -> &[Entry] {
        self.entries.as_deref().unwrap_or_default()
    }

    fn current(&self) -> Option<&Entry> {
        self.rows().get(self.selected)
    }

    fn select(&mut self, index: usize) {
        self.selected = index.min(self.rows().len().saturating_sub(1));
    }

    fn open(&self) -> Option<Action> {
        self.current().map(|entry| Action::Open {
            path: entry.path.clone(),
            taken_at: entry.taken_at,
        })
    }

    pub fn handle_key(&mut self, key: KeyCode) -> Option<Action> {
        self.notice = None;
        match key {
            KeyCode::Esc | KeyCode::Char('q' | 'b' | 'm') => return Some(Action::Back),
            KeyCode::Down | KeyCode::Char('j') => self.select(self.selected + 1),
            KeyCode::Up | KeyCode::Char('k') => self.select(self.selected.saturating_sub(1)),
            KeyCode::Home | KeyCode::Char('g') => self.select(0),
            KeyCode::End | KeyCode::Char('G') => self.select(usize::MAX),
            KeyCode::PageDown => self.select(self.selected + 10),
            KeyCode::PageUp => self.select(self.selected.saturating_sub(10)),
            KeyCode::Enter | KeyCode::Right | KeyCode::Char('l') => return self.open(),
            _ => {}
        }
        None
    }

    /// Click a scan to select it and click it again to open it; the wheel
    /// moves the selection.
    pub fn handle_mouse(&mut self, kind: MouseEventKind, column: u16, row: u16) -> Option<Action> {
        let at = Position::new(column, row);
        match kind {
            MouseEventKind::Down(MouseButton::Left) if self.list_area.contains(at) => {
                let index = self.list_state.offset() + usize::from(row - self.list_area.y);
                if index >= self.rows().len() {
                    return None;
                }
                if index == self.selected {
                    return self.open();
                }
                self.select(index);
            }
            MouseEventKind::ScrollDown => self.select(self.selected + 1),
            MouseEventKind::ScrollUp => self.select(self.selected.saturating_sub(1)),
            _ => {}
        }
        None
    }
}

/// "2026-12-30 22:44" on the local clock, the same in every language.
pub fn moment(at: u64) -> String {
    i64::try_from(at)
        .ok()
        .and_then(|at| Local.timestamp_opt(at, 0).single())
        .map_or_else(
            || "—".to_string(),
            |t| t.format("%Y-%m-%d %H:%M").to_string(),
        )
}

/// What started a scan; a dash when it was saved before that was recorded.
pub fn trigger_label(lang: Lang, trigger: Option<Trigger>) -> &'static str {
    match trigger {
        Some(Trigger::Manual) => lang.t().hist_manual,
        Some(Trigger::Scheduled) => lang.t().hist_scheduled,
        None => "—",
    }
}

/// Keeps the end of `text` when it does not fit `width` columns.
fn shorten(text: &str, width: usize) -> String {
    let count = text.chars().count();
    if count <= width {
        return text.to_string();
    }
    if width == 0 {
        return String::new();
    }
    let tail: String = text.chars().skip(count - (width - 1)).collect();
    format!("…{tail}")
}

pub fn render(frame: &mut Frame, history: &mut History, lang: Lang) {
    let t = lang.t();
    let [column] = Layout::horizontal([Constraint::Max(100)])
        .flex(Flex::Center)
        .areas(frame.area());
    let [list, note, hints] = Layout::vertical([
        Constraint::Min(5),
        Constraint::Length(2),
        Constraint::Length(2),
    ])
    .areas(column);

    let block = focused_panel(t.hist_title);
    let inner = block.inner(list);
    frame.render_widget(block, list);
    let [head, body] = Layout::vertical([Constraint::Length(1), Constraint::Min(0)]).areas(inner);
    history.list_area = body;

    if history.rows().is_empty() {
        let text = if history.entries.is_some() {
            t.hist_empty
        } else {
            t.hist_loading
        };
        frame.render_widget(
            Paragraph::new(Span::styled(format!(" {text}"), Style::new().fg(MUTED))),
            inner,
        );
    } else {
        let [high, medium, low] = [Urgency::High, Urgency::Medium, Urgency::Low]
            .map(|urgency| lang.badge(urgency).trim().to_string());
        frame.render_widget(
            Paragraph::new(Span::styled(
                format!(
                    "  {:<16}  {:<9}  {high:>5} {medium:>5} {low:>5}  {}",
                    t.hist_date, t.hist_type, t.sched_project
                ),
                Style::new().fg(DIM),
            )),
            head,
        );
        // Bar, date, type and the three counts, with the gaps between them.
        let used = 2 + 16 + 2 + 9 + 2 + 17 + 2;
        let room = usize::from(body.width).saturating_sub(used);
        let items: Vec<ListItem> = history
            .rows()
            .iter()
            .enumerate()
            .map(|(index, entry)| {
                let on = index == history.selected;
                let strong = Style::new()
                    .fg(if on { ACCENT } else { FG })
                    .add_modifier(Modifier::BOLD);
                let name = project_name(&entry.path);
                let left = room.saturating_sub(name.chars().count() + 1);
                let s = entry.summary;
                ListItem::new(Line::from(vec![
                    row_bar(on),
                    Span::styled(format!("{:<16}  ", moment(entry.taken_at)), strong),
                    Span::styled(
                        format!("{:<9}  ", trigger_label(lang, entry.trigger)),
                        Style::new().fg(if entry.trigger == Some(Trigger::Scheduled) {
                            FG
                        } else {
                            MUTED
                        }),
                    ),
                    Span::styled(
                        format!("{:>5} {:>5} {:>5}  ", s.urgent, s.medium, s.low),
                        Style::new().fg(FG),
                    ),
                    Span::styled(format!("{name} "), strong),
                    Span::styled(
                        shorten(&entry.path.display().to_string(), left),
                        Style::new().fg(DIM),
                    ),
                ]))
            })
            .collect();
        history.list_state.select(Some(history.selected));
        let rows = List::new(items).highlight_symbol(selected_symbol());
        frame.render_stateful_widget(rows, body, &mut history.list_state);
    }

    if let Some(text) = &history.notice {
        frame.render_widget(
            Paragraph::new(vec![
                Line::raw(""),
                Line::from(Span::styled(format!(" {text}"), Style::new().fg(MUTED))),
            ]),
            note,
        );
    }
    frame.render_widget(
        Paragraph::new(vec![
            Line::raw(""),
            key_hints(&[
                ("↑↓", t.menu_select),
                ("Enter", t.key_open),
                ("shift+l", t.key_language),
                ("Esc", t.key_back),
            ]),
        ]),
        hints,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use store::recents::Summary;

    fn entry(path: &str, taken_at: u64) -> Entry {
        Entry {
            path: PathBuf::from(path),
            taken_at,
            trigger: None,
            summary: Summary::default(),
        }
    }

    #[test]
    fn the_selection_stays_inside_the_list_and_opens_the_scan() {
        let mut history = History::new(None);
        assert_eq!(history.handle_key(KeyCode::Enter), None);
        history.set_entries(vec![entry("/a", 3), entry("/b", 2), entry("/a", 1)]);
        history.handle_key(KeyCode::Up);
        assert_eq!(history.selected, 0);
        history.handle_key(KeyCode::Char('G'));
        history.handle_key(KeyCode::Down);
        assert_eq!(history.selected, 2);
        assert_eq!(
            history.handle_key(KeyCode::Enter),
            Some(Action::Open {
                path: PathBuf::from("/a"),
                taken_at: 1
            })
        );
    }

    #[test]
    fn a_new_scan_on_top_does_not_move_the_selection() {
        let mut history = History::new(Some((PathBuf::from("/b"), 2)));
        history.set_entries(vec![entry("/a", 3), entry("/b", 2)]);
        assert_eq!(history.selected, 1);
        history.set_entries(vec![entry("/a", 4), entry("/a", 3), entry("/b", 2)]);
        assert_eq!(history.selected, 2);
        // The one selected is gone: the selection still points at a row.
        history.set_entries(vec![entry("/a", 4)]);
        assert_eq!(history.selected, 0);
    }
}
