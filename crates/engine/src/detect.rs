use ignore::WalkBuilder;
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

/// Directories that hold dependencies or build output and are never scanned.
const SKIPPED_DIRS: &[&str] = &[
    "node_modules",
    "vendor",
    "target",
    "build",
    "dist",
    ".git",
    ".next",
    ".nuxt",
    "coverage",
    "bower_components",
    "Pods",
    "Carthage",
];

/// Folders of tests and their fixtures. What is in them runs in the test
/// suite, not in production, so a scan leaves them out unless asked.
const TEST_DIRS: &[&str] = &[
    "test",
    "tests",
    "__tests__",
    "spec",
    "e2e",
    "__mocks__",
    "fixtures",
    "testdata",
];

/// Whether the name of a file says it is a test: `a.test.ts`, `a.spec.js`,
/// `test_a.py`, `a_test.py`, `a_test.go`, `conftest.py`.
pub fn is_test_file(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    name.contains(".test.")
        || name.contains(".spec.")
        || name == "conftest.py"
        || (name.starts_with("test_") && name.ends_with(".py"))
        || name.ends_with("_test.py")
        || name.ends_with("_test.go")
}

/// Declares [`Language`] from one row per language: its variant, its name in the
/// reports, its file extensions and, when it has any, its whole file names.
macro_rules! languages {
    ($($variant:ident $label:literal [$($extension:literal)*] $([$($name:literal)*])?;)*) => {
        /// The language of a source file. Most are only recognized: see
        /// [`is_analyzed`](crate::analysis::is_analyzed).
        ///
        /// Saved scans hold the names of the variants, so renaming one makes
        /// the scans that have it unreadable.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
        pub enum Language {
            $($variant,)*
        }

        impl Language {
            pub const ALL: &'static [Language] = &[$(Language::$variant,)*];

            // Two rows with the same extension or file name do not compile.
            #[deny(unreachable_patterns)]
            pub fn from_extension(extension: &str) -> Option<Language> {
                match extension {
                    $($($extension => Some(Language::$variant),)*)*
                    _ => None,
                }
            }

            /// For files known by their whole name, such as `Dockerfile`.
            #[deny(unreachable_patterns)]
            pub fn from_file_name(name: &str) -> Option<Language> {
                match name {
                    $($($($name => Some(Language::$variant),)*)?)*
                    _ => None,
                }
            }

            /// Short human-readable name used in the CLI output.
            pub fn label(self) -> &'static str {
                match self {
                    $(Language::$variant => $label,)*
                }
            }
        }
    };
}

// Languages whose code can call or implement cryptography. Markup, style sheets
// and data formats (HTML, CSS, JSON, YAML...) are left out: they cannot, and
// they would fill the reports of most projects.
//
// Extensions are matched exactly, so the upper case ones in use are listed too.
// The ones that other kinds of files have as well are in `BY_CONTENT`, or
// nowhere when they say too little: `.mod` is also `go.mod`, `.mo` and `.pkl`
// are mostly binary files and `.pro` is mostly ProGuard rules.
languages! {
    Python "Python" ["py"];
    Java "Java" ["java"];
    JavaScriptTypeScript "JS/TS" ["js" "jsx" "mjs" "cjs" "ts" "tsx" "mts" "cts"];
    Go "Go" ["go"];

    Abap "ABAP" ["abap"];
    ActionScript "ActionScript" ["as"];
    Ada "Ada" ["adb" "ads" "ada"];
    Advpl "ADVPL" ["prw" "prx" "tlpp"];
    Agda "Agda" ["agda" "lagda"];
    Al "AL" ["al"];
    Apex "Apex" ["trigger" "apex"];
    Apl "APL" ["apl" "dyalog"];
    AppleScript "AppleScript" ["applescript"];
    ArkTs "ArkTS" ["ets"];
    AspNet "ASP.NET" ["aspx" "ascx" "ashx" "asmx" "asax" "cshtml" "razor"];
    AspectJ "AspectJ" ["aj"];
    Assembly "Assembly" ["asm" "s" "S" "nasm" "a51"];
    Astro "Astro" ["astro"];
    AutoHotkey "AutoHotkey" ["ahk" "ah2"];
    AutoIt "AutoIt" ["au3"];
    Awk "AWK" ["awk" "gawk" "mawk" "nawk"];
    Ballerina "Ballerina" ["bal"];
    Batch "Batch" ["bat" "BAT" "cmd" "CMD"];
    Bicep "Bicep" ["bicep"];
    Bluespec "Bluespec" ["bsv"];
    Boo "Boo" ["boo"];
    Bqn "BQN" ["bqn"];
    C3 "C3" ["c3" "c3i"];
    CCpp "C/C++" ["c" "C" "h" "H" "cc" "cpp" "cxx" "c++" "hh" "hpp" "hxx" "h++" "inl" "ipp" "ixx" "cppm" "tcc" "tpp" "ino"];
    CMake "CMake" ["cmake"] ["CMakeLists.txt"];
    CSharp "C#" ["cs" "csx"];
    Cadence "Cadence" ["cdc"];
    Cairo "Cairo" ["cairo"];
    Carbon "Carbon" ["carbon"];
    Ceylon "Ceylon" ["ceylon"];
    Chapel "Chapel" ["chpl"];
    Circom "Circom" ["circom"];
    Clarion "Clarion" ["clw"];
    Clarity "Clarity" ["clar"];
    ClassicAsp "Classic ASP" ["asp"];
    Clojure "Clojure" ["clj" "cljs" "cljc"];
    Cobol "COBOL" ["cob" "COB" "cbl" "CBL" "cpy" "CPY" "cobol"];
    CoffeeScript "CoffeeScript" ["coffee" "litcoffee"];
    ColdFusion "ColdFusion" ["cfm" "cfc" "cfml"];
    CommonLisp "Common Lisp" ["lisp" "lsp" "asd"];
    Cryptol "Cryptol" ["cry"];
    Crystal "Crystal" ["cr"];
    Cuda "CUDA" ["cu" "cuh"];
    Cue "CUE" ["cue"];
    Cython "Cython" ["pyx" "pxd" "pxi"];
    D "D" ["di"];
    Dafny "Dafny" ["dfy"];
    Dart "Dart" ["dart"];
    DataWeave "DataWeave" ["dwl"];
    Dockerfile "Dockerfile" ["dockerfile" "containerfile"] ["Dockerfile" "Containerfile"];
    EasyCrypt "EasyCrypt" ["ec"];
    Eiffel "Eiffel" ["e"];
    Elixir "Elixir" ["ex" "exs"];
    Elm "Elm" ["elm"];
    Elvish "Elvish" ["elv"];
    EmacsLisp "Emacs Lisp" ["el"];
    Erlang "Erlang" ["erl" "hrl" "escript" "xrl" "yrl"];
    FSharp "F#" ["fs" "fsi" "fsx"];
    FStar "F*" ["fst" "fsti"];
    Factor "Factor" ["factor"];
    Fantom "Fantom" ["fan"];
    Fennel "Fennel" ["fnl"];
    Fish "Fish" ["fish"];
    Forth "Forth" ["fth" "4th" "forth"];
    Fortran "Fortran" ["f" "F" "for" "FOR" "f77" "F77" "f90" "F90" "f95" "F95" "f03" "F03" "f08" "F08"];
    Futhark "Futhark" ["fut"];
    GdScript "GDScript" ["gd"];
    Gleam "Gleam" ["gleam"];
    Glsl "GLSL" ["glsl" "vert" "frag" "geom" "tesc" "tese" "comp" "vs" "vsh" "fsh"];
    Groovy "Groovy" ["groovy" "gvy" "gradle"] ["Jenkinsfile"];
    Hack "Hack" ["hack" "hhi"];
    Hare "Hare" ["ha"];
    Haskell "Haskell" ["hs" "lhs" "hsc"];
    Haxe "Haxe" ["hx"];
    Hcl "HCL" ["tf" "tofu" "hcl" "nomad"];
    Hlsl "HLSL" ["hlsl" "hlsli" "fx" "fxh" "cginc"];
    Hy "Hy" ["hy"];
    Idris "Idris" ["idr" "lidr"];
    Imba "Imba" ["imba"];
    InnoSetup "Inno Setup" ["iss"];
    Isabelle "Isabelle" ["thy"];
    J "J" ["ijs"];
    Janet "Janet" ["janet"];
    Jcl "JCL" ["jcl"];
    Jsonnet "Jsonnet" ["jsonnet" "libsonnet"];
    Jsp "JSP" ["jsp" "jspx" "jspf"];
    Julia "Julia" ["jl"];
    Jupyter "Jupyter" ["ipynb"];
    Just "Just" ["just"] ["justfile" "Justfile"];
    Koka "Koka" ["kk"];
    Kotlin "Kotlin" ["kt" "kts"];
    Lean "Lean" ["lean"];
    Leo "Leo" ["leo"];
    Lfe "LFE" ["lfe"];
    Ligo "LIGO" ["ligo" "mligo" "religo" "jsligo"];
    LiveScript "LiveScript" ["ls"];
    Llvm "LLVM IR" ["ll"];
    Lsl "LSL" ["lsl"];
    Lua "Lua" ["lua" "rockspec" "nse"];
    Luau "Luau" ["luau"];
    M4 "M4" ["m4"] ["configure.ac"];
    Makefile "Makefile" ["mk" "mak"] ["Makefile" "makefile" "GNUmakefile" "BSDmakefile" "Makefile.am" "Makefile.in"];
    Matlab "MATLAB" ["m"];
    Meson "Meson" [] ["meson.build" "meson.options" "meson_options.txt"];
    Metal "Metal" ["metal"];
    Mojo "Mojo" ["mojo"];
    MoonBit "MoonBit" ["mbt"];
    MoonScript "MoonScript" ["moon"];
    Move "Move" ["move"];
    Mql "MQL" ["mq4" "mq5" "mqh"];
    Nextflow "Nextflow" ["nf"];
    Nim "Nim" ["nim" "nims" "nimble"];
    Nix "Nix" ["nix"];
    Noir "Noir" ["nr"];
    Nsis "NSIS" ["nsi" "nsh"];
    Nushell "Nushell" ["nu"];
    OCaml "OCaml" ["ml" "mli" "mll" "mly"];
    ObjectiveC "Objective-C" ["mm"];
    Odin "Odin" ["odin"];
    OpenCl "OpenCL" ["cl" "opencl"];
    OpenQasm "OpenQASM" ["qasm"];
    P4 "P4" ["p4"];
    Pact "Pact" ["pact"];
    Pascal "Pascal" ["pas" "dpr" "dpk" "lpr" "pascal"];
    Pawn "Pawn" ["pwn"];
    Perl "Perl" ["pl" "PL" "pm" "psgi"];
    Php "PHP" ["php" "phtml" "php3" "php4" "php5" "phps"];
    Pike "Pike" ["pike"];
    PlI "PL/I" ["pli" "pl1"];
    PlSql "PL/SQL" ["pls" "plb" "pck" "pkb" "pks" "plsql"];
    Pony "Pony" ["pony"];
    PowerBuilder "PowerBuilder" ["sru" "srw" "sra"];
    PowerShell "PowerShell" ["ps1" "psm1" "psd1"];
    Processing "Processing" ["pde"];
    Prolog "Prolog" ["prolog" "yap"];
    Puppet "Puppet" ["pp"];
    PureScript "PureScript" ["purs"];
    QSharp "Q#" ["qs"];
    Qml "QML" ["qml"];
    R "R" ["r" "R"];
    Racket "Racket" ["rkt" "rktl"];
    Raku "Raku" ["raku" "rakumod" "p6" "pl6" "pm6"];
    ReScript "ReScript" ["resi"];
    Reason "Reason" ["re" "rei"];
    Rebol "Rebol" ["reb" "rebol"];
    Red "Red" ["red"];
    Rego "Rego" ["rego"];
    Rexx "REXX" ["rexx" "rex"];
    Ring "Ring" ["ring"];
    Roc "Roc" ["roc"];
    Rocq "Rocq" ["coq"];
    Rpg "RPG" ["rpgle" "sqlrpgle"];
    Ruby "Ruby" ["rb" "rake" "gemspec" "podspec" "ru"] ["Gemfile" "Rakefile" "Podfile" "Vagrantfile" "Fastfile" "Brewfile" "Guardfile" "Capfile" "Dangerfile" "Berksfile"];
    Rust "Rust" ["rs"];
    Sage "SageMath" ["sage"];
    Sas "SAS" ["sas"];
    Scala "Scala" ["scala" "sc" "sbt"];
    Scheme "Scheme" [];
    Scilab "Scilab" ["sci" "sce"];
    Scilla "Scilla" ["scilla"];
    Shell "Shell" ["sh" "bash" "zsh" "ksh" "csh" "tcsh" "bats" "command"];
    Smali "Smali" ["smali"];
    Smalltalk "Smalltalk" [];
    Snakemake "Snakemake" ["smk"] ["Snakefile"];
    Solidity "Solidity" ["sol"];
    Sql "SQL" ["sql" "pgsql"];
    Squirrel "Squirrel" ["nut"];
    StandardMl "Standard ML" ["sml"];
    Starlark "Starlark" ["bzl" "star" "bazel"] ["BUILD" "WORKSPACE" "BUCK" "Tiltfile"];
    Stata "Stata" ["do" "ado" "mata"];
    Svelte "Svelte" ["svelte"];
    Sway "Sway" ["sw"];
    Swift "Swift" ["swift"];
    SystemVerilog "SystemVerilog" ["sv" "svh"];
    Tact "Tact" ["tact"];
    Tcl "Tcl" ["tcl"];
    Teal "TEAL" ["teal"];
    TlaPlus "TLA+" ["tla"];
    Tolk "Tolk" ["tolk"];
    V "V" [];
    Vala "Vala" ["vala" "vapi"];
    VbScript "VBScript" ["vbs"];
    Vcl "VCL" ["vcl"];
    Verilog "Verilog" ["v" "vh"];
    Vhdl "VHDL" ["vhd" "vhdl"];
    VimScript "Vim Script" ["vim"];
    VisualBasic "Visual Basic" ["vb" "bas" "vba"];
    Vue "Vue" ["vue"];
    Vyper "Vyper" ["vy"];
    WebAssembly "WebAssembly" ["wat" "wast"];
    Wgsl "WGSL" ["wgsl"];
    Wolfram "Wolfram" ["wl" "wls"];
    Wren "Wren" ["wren"];
    XBase "xBase" ["prg"];
    XQuery "XQuery" ["xq" "xqy" "xquery" "xqm"];
    Xtend "Xtend" ["xtend"];
    Yara "YARA" ["yar" "yara"];
    Yul "Yul" ["yul"];
    Zeek "Zeek" ["zeek"];
    Zig "Zig" ["zig"];
    Zokrates "ZoKrates" ["zok"];
}

/// Extensions that do not tell the language by themselves, and what a line of the
/// file starts with when it is in this one. A file with no such line is in the
/// language that has the extension in the table above, if there is one.
const BY_CONTENT: &[(&[&str], &[&str], Language)] = &[
    (
        &["h"],
        &[
            "#import ",
            "@import ",
            "@interface ",
            "@protocol ",
            "@class ",
        ],
        Language::ObjectiveC,
    ),
    (
        &["m"],
        &[
            "#import ",
            "#include ",
            "@import ",
            "@interface ",
            "@implementation ",
            "extern ",
            "int main",
        ],
        Language::ObjectiveC,
    ),
    (
        &["v"],
        &[
            "Require ",
            "From ",
            "Definition ",
            "Inductive ",
            "Lemma ",
            "Theorem ",
        ],
        Language::Rocq,
    ),
    (&["v"], &["fn ", "pub fn "], Language::V),
    (&["pl"], &[":-"], Language::Prolog),
    (
        &["fs"],
        &[
            "#version ",
            "precision ",
            "uniform ",
            "varying ",
            "void main",
        ],
        Language::Glsl,
    ),
    // Or a LaTeX class.
    (
        &["cls"],
        &["public ", "Public ", "global ", "@isTest", "@IsTest"],
        Language::Apex,
    ),
    (&["cls"], &["VERSION "], Language::VisualBasic),
    // Or the dependencies of an object file, written by the compiler for make.
    (
        &["d"],
        &["import ", "module ", "void main", "int main"],
        Language::D,
    ),
    // Or a compiled resource, of Windows or Godot.
    (
        &["res"],
        &["let ", "module ", "open ", "type ", "external ", "@"],
        Language::ReScript,
    ),
    // Or a tree-sitter query, a map style, a Salt state or a web template.
    (
        &["scm", "sld", "sls", "ss"],
        &["(define", "(import ", "(library ", "(use-modules"],
        Language::Scheme,
    ),
    // Or a StringTemplate.
    (
        &["st"],
        &["Class {", "Extension {", "Object subclass:", "!"],
        Language::Smalltalk,
    ),
];

/// How the file at `path` begins, which is enough to tell its language. Empty
/// when it cannot be read.
fn beginning(path: &Path) -> String {
    let mut bytes = Vec::new();
    if let Ok(file) = File::open(path) {
        let _ = file.take(8 * 1024).read_to_end(&mut bytes);
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

/// The language of the file at `path`, from its name or its extension. Only the
/// files with an extension in [`BY_CONTENT`] are opened.
fn language_of(path: &Path) -> Option<Language> {
    let name = path.file_name().and_then(|name| name.to_str());
    if let Some(language) = name.and_then(Language::from_file_name) {
        return Some(language);
    }
    let extension = path.extension()?.to_str()?;
    let mut candidates = BY_CONTENT
        .iter()
        .filter(|(extensions, ..)| extensions.contains(&extension))
        .peekable();
    if candidates.peek().is_some() {
        let text = beginning(path);
        let has = |starts: &[&str]| {
            text.lines()
                .any(|line| starts.iter().any(|start| line.starts_with(start)))
        };
        if let Some((_, _, language)) = candidates.find(|(_, starts, _)| has(starts)) {
            return Some(*language);
        }
    }
    Language::from_extension(extension)
}

/// Every file under `root` that the scan looks at: `.gitignore` is respected,
/// dependency and build folders are skipped, and so are the folders of tests
/// unless `include_tests` is set.
fn walk_files(root: &Path, include_tests: bool) -> impl Iterator<Item = PathBuf> {
    WalkBuilder::new(root)
        .require_git(false)
        .filter_entry(move |entry| {
            let is_skipped_dir = entry.depth() > 0
                && entry.file_type().is_some_and(|t| t.is_dir())
                && entry.file_name().to_str().is_some_and(|name| {
                    SKIPPED_DIRS.contains(&name) || (!include_tests && TEST_DIRS.contains(&name))
                });
            !is_skipped_dir
        })
        .build()
        .filter_map(Result::ok)
        .filter(|entry| entry.file_type().is_some_and(|t| t.is_file()))
        .map(|entry| entry.into_path())
}

/// Walks `root` and returns every source file in a recognized language, leaving
/// out the tests.
pub fn scan_source_files(root: &Path) -> Vec<(PathBuf, Language)> {
    scan_source_files_with(root, false)
}

/// Like [`scan_source_files`], with the tests too when `include_tests` is set.
pub fn scan_source_files_with(root: &Path, include_tests: bool) -> Vec<(PathBuf, Language)> {
    walk_files(root, include_tests)
        .filter(|path| include_tests || !is_test_file(path))
        .filter_map(|path| language_of(&path).map(|language| (path, language)))
        .collect()
}

/// Walks `root` and returns the dependency manifests and lockfiles of the
/// projects in it (`package.json`, `package-lock.json`, `yarn.lock`, ...).
pub fn scan_manifests(root: &Path) -> Vec<PathBuf> {
    scan_manifests_with(root, false)
}

/// Like [`scan_manifests`], with those inside folders of tests when
/// `include_tests` is set.
pub fn scan_manifests_with(root: &Path, include_tests: bool) -> Vec<PathBuf> {
    walk_files(root, include_tests)
        .filter(|path| crate::modules::javascript::manifest::is_manifest(path))
        .collect()
}

#[cfg(test)]
mod test_filter_tests {
    use super::*;

    fn tree(name: &str) -> PathBuf {
        let root =
            std::env::temp_dir().join(format!("agentq-testfilter-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for dir in ["src", "test", "src/__tests__", "tools/e2e"] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
        }
        for file in [
            "src/app.js",
            "src/app.test.js",
            "src/app.spec.ts",
            "src/__tests__/a.js",
            "test/b.js",
            "tools/e2e/c.js",
            "tools/run.py",
            "tools/test_run.py",
            "tools/conftest.py",
        ] {
            std::fs::write(root.join(file), "").unwrap();
        }
        root
    }

    fn names(files: Vec<(PathBuf, Language)>, root: &Path) -> Vec<String> {
        let mut names: Vec<String> = files
            .into_iter()
            .map(|(p, _)| p.strip_prefix(root).unwrap().display().to_string())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn tests_are_left_out_unless_asked_for() {
        let root = tree("left-out");
        assert_eq!(
            names(scan_source_files(&root), &root),
            ["src/app.js", "tools/run.py"]
        );
        assert_eq!(names(scan_source_files_with(&root, true), &root).len(), 9);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_project_inside_a_test_folder_is_still_scanned_when_it_is_the_root() {
        let root = tree("as-root");
        let inside = root.join("test");
        assert_eq!(names(scan_source_files(&inside), &inside), ["b.js"]);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn test_files_are_told_by_their_names() {
        assert!(is_test_file(Path::new("a/b.test.tsx")));
        assert!(is_test_file(Path::new("x_test.go")));
        assert!(!is_test_file(Path::new("src/latest.js")));
        assert!(!is_test_file(Path::new("src/contest.py")));
    }
}

#[cfg(test)]
mod language_tests {
    use super::*;
    use std::collections::HashSet;

    /// The language given to a file called `name` that holds `text`.
    fn language(name: &str, text: impl AsRef<[u8]>) -> Option<Language> {
        let folder = format!("agentq-language-{}-{name}", std::process::id());
        let folder = std::env::temp_dir().join(folder);
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join(name), text).unwrap();
        let found = scan_source_files(&folder);
        let _ = std::fs::remove_dir_all(&folder);
        found.first().map(|(_, language)| *language)
    }

    #[test]
    fn every_language_has_a_name_of_its_own() {
        // The reports count files by name, so two equal ones would be mixed.
        let names: HashSet<_> = Language::ALL.iter().map(|l| l.label()).collect();
        assert_eq!(names.len(), Language::ALL.len());
    }

    #[test]
    fn files_are_recognized_by_their_extension() {
        for (name, expected) in [
            ("main.rs", Language::Rust),
            ("Program.cs", Language::CSharp),
            ("main.c", Language::CCpp),
            ("main.cpp", Language::CCpp),
            ("App.kt", Language::Kotlin),
            ("App.swift", Language::Swift),
            ("index.php", Language::Php),
            ("app.rb", Language::Ruby),
            ("plot.R", Language::R),
            ("deploy.sh", Language::Shell),
            ("main.tf", Language::Hcl),
            ("Token.sol", Language::Solidity),
            ("App.vue", Language::Vue),
        ] {
            assert_eq!(language(name, ""), Some(expected), "{name}");
        }
    }

    #[test]
    fn files_without_an_extension_are_recognized_by_their_name() {
        for (name, expected) in [
            ("Dockerfile", Language::Dockerfile),
            ("Makefile", Language::Makefile),
            ("CMakeLists.txt", Language::CMake),
            ("Jenkinsfile", Language::Groovy),
            ("Gemfile", Language::Ruby),
            ("meson.build", Language::Meson),
        ] {
            assert_eq!(language(name, ""), Some(expected), "{name}");
        }
    }

    #[test]
    fn files_that_are_not_code_are_left_out() {
        for name in [
            "index.html",
            "style.css",
            "README.md",
            "package.json",
            "config.yaml",
            "Cargo.toml",
            "Gemfile.lock",
            "notes.txt",
            "go.mod",
            "messages.mo",
            "model.pkl",
            "proguard-rules.pro",
            "LICENSE",
        ] {
            assert_eq!(language(name, ""), None, "{name}");
        }
    }

    #[test]
    fn an_extension_with_several_uses_is_settled_by_the_content() {
        let objective_c = Some(Language::ObjectiveC);
        for (name, text, expected) in [
            ("a.m", "% sum\nfunction y = f(x)\n", Some(Language::Matlab)),
            ("a.m", "// App\n#import \"App.h\"\n", objective_c),
            ("a.m", "int main(void) {\n", objective_c),
            ("a.h", "#include <stdio.h>\n", Some(Language::CCpp)),
            ("a.h", " * @interface in a comment\n", Some(Language::CCpp)),
            ("a.h", "@interface App : NSObject\n", objective_c),
            ("a.v", "module top(input clk);\n", Some(Language::Verilog)),
            ("a.v", "Require Import List.\n", Some(Language::Rocq)),
            ("a.v", "module main\n\nfn main() {\n", Some(Language::V)),
            ("a.pl", "use strict;\n", Some(Language::Perl)),
            ("a.pl", ":- module(a, []).\n", Some(Language::Prolog)),
            ("a.cls", "public class A {}\n", Some(Language::Apex)),
            ("a.cls", "VERSION 1.0 CLASS\n", Some(Language::VisualBasic)),
            ("a.cls", "\\NeedsTeXFormat{LaTeX2e}\n", None),
            ("a.fs", "module A\nlet x = 1\n", Some(Language::FSharp)),
            ("a.fs", "#version 330 core\n", Some(Language::Glsl)),
            ("a.d", "module a;\n", Some(Language::D)),
            ("a.d", "a.o: a.c a.h\n", None),
            ("a.res", "let x = 1\n", Some(Language::ReScript)),
            ("a.res", "\0\0\0\0 \0\0\0", None),
            ("a.scm", "(define x 1)\n", Some(Language::Scheme)),
            ("a.scm", "(comment) @comment\n", None),
            ("a.st", "Object subclass: #A\n", Some(Language::Smalltalk)),
            ("a.st", "Hello, {name}!\n", None),
        ] {
            assert_eq!(language(name, text), expected, "{name}: {text:?}");
        }
        // Accents in Latin-1, which is not valid UTF-8, do not get in the way.
        let latin_1 = b"// vers\xe3o\n#import \"App.h\"\n";
        assert_eq!(language("a.m", latin_1), objective_c);
    }

    #[cfg(unix)]
    #[test]
    fn a_name_that_is_not_utf_8_does_not_hide_the_file() {
        use std::os::unix::ffi::OsStrExt;
        let name = std::ffi::OsStr::from_bytes(b"a\xe7\xe3o.py");
        assert_eq!(language_of(Path::new(name)), Some(Language::Python));
    }
}
