//! The analyses of a project as they were when they ran, kept in
//! `~/.agentq/history/`: one folder per project, one file per scan.
//!
//! The history of projects would be only a list of names and numbers without
//! this: opening a project from it shows what was found back then, at once,
//! and the user decides when to scan again. Older scans stay, so the sidebar
//! can list the dates of a project and open any of them. A missing or broken
//! file is the same as no snapshot.

use crate::config::Settings;
use crate::recents::Summary;
use engine::analysis::Analysis;
use engine::assess::Assessment;
use engine::detect::Language;
use engine::i18n::Lang;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// What started a scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Trigger {
    /// The user asked for it there and then.
    Manual,
    /// Its time came (see [`crate::schedule`]).
    Scheduled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub path: PathBuf,
    /// When the scan finished, in seconds since the Unix epoch.
    pub taken_at: u64,
    /// Unknown for analyses saved before this was recorded.
    #[serde(default)]
    pub trigger: Option<Trigger>,
    /// The language the advice was written in (`Lang::code`).
    pub lang: String,
    pub summary: Summary,
    /// Source languages found, most files first.
    pub languages: Vec<(Language, usize)>,
    /// Most urgent first.
    pub findings: Vec<Assessment>,
}

/// A saved analysis without its findings: enough to list it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Entry {
    pub path: PathBuf,
    pub taken_at: u64,
    #[serde(default)]
    pub trigger: Option<Trigger>,
    pub summary: Summary,
}

/// A stable 64-bit hash (FNV-1a): the file name must not change between
/// versions of Rust, which is why `DefaultHasher` is not used.
fn fnv(text: &str) -> u64 {
    text.bytes().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    })
}

/// How many analyses are kept for one project; the oldest are dropped.
pub const MAX_PER_PROJECT: usize = 20;

/// The folder that holds every analysis of `project`.
fn project_dir(dir: &Path, project: &Path) -> PathBuf {
    let name: String = project
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .take(40)
        .collect();
    let hash = fnv(&project.to_string_lossy());
    dir.join(format!("{name}-{hash:016x}"))
}

fn file_in(dir: &Path, project: &Path, taken_at: u64) -> PathBuf {
    project_dir(dir, project).join(format!("{taken_at}.json"))
}

impl Snapshot {
    /// What a finished analysis of `path` looks like in the history: the
    /// findings most urgent first and the languages most files first.
    pub fn from_analysis(
        path: &Path,
        analysis: &Analysis,
        lang: Lang,
        taken_at: u64,
        trigger: Trigger,
    ) -> Snapshot {
        let mut languages: Vec<(Language, usize)> = Vec::new();
        for (_, language) in &analysis.files {
            match languages.iter_mut().find(|(l, _)| l == language) {
                Some((_, n)) => *n += 1,
                None => languages.push((*language, 1)),
            }
        }
        languages.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
        let mut findings = analysis.assessments.clone();
        findings.sort_by(|a, b| {
            b.urgency.cmp(&a.urgency).then_with(|| {
                (&a.finding.file, a.finding.line).cmp(&(&b.finding.file, b.finding.line))
            })
        });
        Snapshot {
            path: path.to_path_buf(),
            taken_at,
            trigger: Some(trigger),
            lang: lang.code().to_string(),
            summary: Summary::from_analysis(analysis),
            languages,
            findings,
        }
    }

    pub fn dir() -> Option<PathBuf> {
        Settings::dir().map(|dir| dir.join("history"))
    }

    /// When each analysis of `project` was made, newest first.
    pub fn versions(project: &Path) -> Vec<u64> {
        Snapshot::dir().map_or_else(Vec::new, |dir| Snapshot::versions_in(&dir, project))
    }

    /// The analyses of `project`, newest first, without their findings.
    pub fn entries(project: &Path) -> Vec<Entry> {
        Snapshot::dir().map_or_else(Vec::new, |dir| {
            Snapshot::entries_in(&dir, &project_dir(&dir, project))
        })
    }

    /// The analyses of every project, newest first, without their findings.
    pub fn all_entries() -> Vec<Entry> {
        Snapshot::dir().map_or_else(Vec::new, |dir| Snapshot::all_entries_in(&dir))
    }

    /// The latest analysis of `project`.
    pub fn load(project: &Path) -> Option<Snapshot> {
        let dir = Snapshot::dir()?;
        let latest = *Snapshot::versions_in(&dir, project).first()?;
        Snapshot::load_from(&dir, project, latest)
    }

    /// The analysis of `project` made at `taken_at`.
    pub fn load_at(project: &Path, taken_at: u64) -> Option<Snapshot> {
        Snapshot::load_from(&Snapshot::dir()?, project, taken_at)
    }

    pub fn save(&self) -> std::io::Result<()> {
        let dir = Snapshot::dir().ok_or_else(|| std::io::Error::other("no home folder"))?;
        self.save_to(&dir)
    }

    /// Forgets every analysis of `project`.
    pub fn remove(project: &Path) {
        if let Some(dir) = Snapshot::dir() {
            let _ = std::fs::remove_dir_all(project_dir(&dir, project));
        }
    }

    /// Forgets the analysis of `project` made at `taken_at`.
    pub fn remove_at(project: &Path, taken_at: u64) {
        if let Some(dir) = Snapshot::dir() {
            Snapshot::remove_at_in(&dir, project, taken_at);
        }
    }

    fn remove_at_in(dir: &Path, project: &Path, taken_at: u64) {
        let _ = std::fs::remove_file(file_in(dir, project, taken_at));
    }

    fn versions_in(dir: &Path, project: &Path) -> Vec<u64> {
        let Ok(entries) = std::fs::read_dir(project_dir(dir, project)) else {
            return Vec::new();
        };
        let mut found: Vec<u64> = entries
            .flatten()
            .filter_map(|e| e.path().file_stem()?.to_str()?.parse().ok())
            .collect();
        found.sort_unstable_by(|a, b| b.cmp(a));
        found
    }

    fn all_entries_in(dir: &Path) -> Vec<Entry> {
        let Ok(folders) = std::fs::read_dir(dir) else {
            return Vec::new();
        };
        let mut found: Vec<Entry> = folders
            .flatten()
            .flat_map(|folder| Snapshot::entries_in(dir, &folder.path()))
            .collect();
        found.sort_by(|a, b| {
            b.taken_at
                .cmp(&a.taken_at)
                .then_with(|| a.path.cmp(&b.path))
        });
        found
    }

    /// The entries of one project's `folder`. A file that is broken, or that is
    /// not where its own path and time say it should be, could not be opened
    /// from the list, so it is left out.
    fn entries_in(dir: &Path, folder: &Path) -> Vec<Entry> {
        let Ok(files) = std::fs::read_dir(folder) else {
            return Vec::new();
        };
        let mut found: Vec<Entry> = files
            .flatten()
            .filter_map(|file| {
                let text = std::fs::read_to_string(file.path()).ok()?;
                let entry: Entry = serde_json::from_str(&text).ok()?;
                (file_in(dir, &entry.path, entry.taken_at) == file.path()).then_some(entry)
            })
            .collect();
        found.sort_by_key(|entry| std::cmp::Reverse(entry.taken_at));
        found
    }

    fn load_from(dir: &Path, project: &Path, taken_at: u64) -> Option<Snapshot> {
        let text = std::fs::read_to_string(file_in(dir, project, taken_at)).ok()?;
        let snapshot: Snapshot = serde_json::from_str(&text).ok()?;
        // A name clash must never show another project's findings.
        (snapshot.path == project).then_some(snapshot)
    }

    fn save_to(&self, dir: &Path) -> std::io::Result<()> {
        std::fs::create_dir_all(project_dir(dir, &self.path))?;
        let text = serde_json::to_string(self).map_err(std::io::Error::other)?;
        std::fs::write(file_in(dir, &self.path, self.taken_at), text)?;
        for old in Snapshot::versions_in(dir, &self.path)
            .into_iter()
            .skip(MAX_PER_PROJECT)
        {
            let _ = std::fs::remove_file(file_in(dir, &self.path, old));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use engine::analysis::analyze_directory;
    use engine::i18n::Lang;

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("agentq-snap-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sample(path: &Path, taken_at: u64) -> Snapshot {
        Snapshot {
            path: path.to_path_buf(),
            taken_at,
            trigger: Some(Trigger::Manual),
            lang: Lang::En.code().to_string(),
            summary: Summary::default(),
            languages: vec![],
            findings: vec![],
        }
    }

    #[test]
    fn an_analysis_comes_back_as_it_was_saved() {
        let project = temp("project");
        std::fs::write(
            project.join("a.js"),
            "const c = require('crypto'); c.createHash('md5'); c.generateKeyPairSync('rsa', { modulusLength: 2048 });",
        )
        .unwrap();
        let analysis = analyze_directory(&project, Lang::En);
        assert!(!analysis.assessments.is_empty());
        let snapshot = Snapshot {
            path: project.clone(),
            taken_at: 42,
            trigger: Some(Trigger::Scheduled),
            lang: Lang::En.code().to_string(),
            summary: Summary::from_analysis(&analysis),
            languages: vec![(Language::JavaScriptTypeScript, 1)],
            findings: analysis.assessments,
        };
        let store = temp("store");
        snapshot.save_to(&store).unwrap();
        assert_eq!(Snapshot::load_from(&store, &project, 42), Some(snapshot));
        let _ = std::fs::remove_dir_all(&project);
        let _ = std::fs::remove_dir_all(&store);
    }

    #[test]
    fn every_scan_is_kept_newest_first_and_the_oldest_are_dropped() {
        let store = temp("many");
        let project = Path::new("/p/app");
        for at in 1..=(MAX_PER_PROJECT as u64 + 3) {
            sample(project, at).save_to(&store).unwrap();
        }
        let versions = Snapshot::versions_in(&store, project);
        assert_eq!(versions.len(), MAX_PER_PROJECT);
        assert_eq!(versions[0], MAX_PER_PROJECT as u64 + 3);
        assert_eq!(*versions.last().unwrap(), 4);
        assert!(Snapshot::load_from(&store, project, 1).is_none());
        assert!(Snapshot::load_from(&store, project, 10).is_some());
        let _ = std::fs::remove_dir_all(&store);
    }

    #[test]
    fn one_analysis_can_be_dropped_and_the_others_stay() {
        let store = temp("drop");
        let project = Path::new("/p/app");
        for at in [10, 20, 30] {
            sample(project, at).save_to(&store).unwrap();
        }
        Snapshot::remove_at_in(&store, project, 20);
        assert_eq!(Snapshot::versions_in(&store, project), [30, 10]);
        let _ = std::fs::remove_dir_all(&store);
    }

    #[test]
    fn projects_with_the_same_name_do_not_share_a_folder() {
        let dir = Path::new("/store");
        assert_ne!(
            project_dir(dir, Path::new("/a/app")),
            project_dir(dir, Path::new("/b/app"))
        );
        assert_eq!(
            project_dir(dir, Path::new("/a/app")),
            project_dir(dir, Path::new("/a/app"))
        );
    }

    #[test]
    fn an_analysis_saved_before_triggers_were_recorded_still_opens() {
        let store = temp("old");
        let project = Path::new("/p/app");
        sample(project, 7).save_to(&store).unwrap();
        let file = file_in(&store, project, 7);
        let text = std::fs::read_to_string(&file).unwrap();
        let old = text.replace("\"trigger\":\"manual\",", "");
        assert_ne!(old, text);
        std::fs::write(&file, old).unwrap();

        let snapshot = Snapshot::load_from(&store, project, 7).unwrap();
        assert_eq!(snapshot.trigger, None);
        assert_eq!(Snapshot::all_entries_in(&store)[0].trigger, None);
        let _ = std::fs::remove_dir_all(&store);
    }

    #[test]
    fn an_analysis_saved_before_purposes_had_a_confidence_still_opens() {
        let project = temp("old-purpose-project");
        std::fs::write(
            project.join("a.js"),
            "const c = require('crypto'); c.createECDH('secp256k1');",
        )
        .unwrap();
        let analysis = analyze_directory(&project, Lang::En);
        let store = temp("old-purpose");
        Snapshot::from_analysis(&project, &analysis, Lang::En, 7, Trigger::Manual)
            .save_to(&store)
            .unwrap();
        let file = file_in(&store, &project, 7);
        let text = std::fs::read_to_string(&file).unwrap();
        let old = text.replace("\"purpose_confidence\":\"high\",", "");
        assert_ne!(old, text);
        std::fs::write(&file, old).unwrap();

        let snapshot = Snapshot::load_from(&store, &project, 7).unwrap();
        assert_eq!(snapshot.findings.len(), 1);
        assert_eq!(snapshot.findings[0].finding.purpose_confidence, None);
        let _ = std::fs::remove_dir_all(&project);
        let _ = std::fs::remove_dir_all(&store);
    }

    #[test]
    fn the_analyses_of_every_project_are_listed_newest_first() {
        let store = temp("all");
        let (a, b) = (Path::new("/p/a"), Path::new("/p/b"));
        sample(a, 10).save_to(&store).unwrap();
        sample(b, 20).save_to(&store).unwrap();
        let mut scheduled = sample(a, 30);
        scheduled.trigger = Some(Trigger::Scheduled);
        scheduled.save_to(&store).unwrap();
        // Neither a broken file nor one under the wrong name can be opened.
        std::fs::write(file_in(&store, a, 40), "not json").unwrap();
        std::fs::copy(file_in(&store, b, 20), file_in(&store, a, 50)).unwrap();

        let listed: Vec<_> = Snapshot::all_entries_in(&store)
            .into_iter()
            .map(|e| (e.path, e.taken_at, e.trigger))
            .collect();
        assert_eq!(
            listed,
            [
                (a.to_path_buf(), 30, Some(Trigger::Scheduled)),
                (b.to_path_buf(), 20, Some(Trigger::Manual)),
                (a.to_path_buf(), 10, Some(Trigger::Manual)),
            ]
        );
        assert_eq!(
            Snapshot::entries_in(&store, &project_dir(&store, a)).len(),
            2
        );
        let _ = std::fs::remove_dir_all(&store);
    }

    #[test]
    fn missing_or_broken_files_are_no_snapshot() {
        let store = temp("junk");
        let project = Path::new("/no/such/project");
        assert_eq!(Snapshot::load_from(&store, project, 5), None);
        assert!(Snapshot::versions_in(&store, project).is_empty());
        std::fs::create_dir_all(project_dir(&store, project)).unwrap();
        std::fs::write(file_in(&store, project, 5), "not json").unwrap();
        assert_eq!(Snapshot::load_from(&store, project, 5), None);
        let _ = std::fs::remove_dir_all(&store);
    }
}
