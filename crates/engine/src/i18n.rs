//! Translations of everything agentq says to the user.
//!
//! Every message lives in one table, written once per language. The table is
//! expanded by a macro into a struct and one constant per language, so a
//! message that is missing in a language does not compile.

use crate::analysis::is_analyzed;
use crate::assess::{Recommendation, Replacements, Urgency};
use crate::detect::Language;
use crate::finding::{Confidence, Finding, NistStatus, Purpose};
use crate::knowledge::Attack;
use std::fmt::Display;

/// Languages the interface and reports can be shown in.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Lang {
    #[default]
    En,
    PtBr,
}

impl Lang {
    /// Reads a language tag such as `en`, `pt`, `pt-BR` or `pt_BR.UTF-8`.
    pub fn parse(tag: &str) -> Option<Lang> {
        let tag = tag.split('.').next().unwrap_or(tag).replace('_', "-");
        match tag.to_ascii_lowercase().as_str() {
            "en" | "en-us" | "en-gb" => Some(Lang::En),
            "pt" | "pt-br" | "pt-pt" => Some(Lang::PtBr),
            _ => None,
        }
    }

    /// The language of the environment (`LC_ALL`, `LC_MESSAGES`, then `LANG`),
    /// or English when it is not one we translate to.
    pub fn detect() -> Lang {
        let value = ["LC_ALL", "LC_MESSAGES", "LANG"]
            .iter()
            .filter_map(|name| std::env::var(name).ok())
            .find(|value| !value.is_empty());
        Lang::from_locale(value.as_deref())
    }

    /// Picks the language for a locale value such as `pt_BR.UTF-8`.
    pub fn from_locale(locale: Option<&str>) -> Lang {
        match locale {
            Some(value) if value.to_ascii_lowercase().starts_with("pt") => Lang::PtBr,
            _ => Lang::En,
        }
    }

    /// The other language, for a key that toggles between them.
    pub fn other(self) -> Lang {
        match self {
            Lang::En => Lang::PtBr,
            Lang::PtBr => Lang::En,
        }
    }

    pub fn code(self) -> &'static str {
        match self {
            Lang::En => "en",
            Lang::PtBr => "pt-BR",
        }
    }

    pub fn t(self) -> &'static Text {
        match self {
            Lang::En => &EN,
            Lang::PtBr => &PT_BR,
        }
    }

    pub fn purpose(self, purpose: Purpose) -> &'static str {
        let t = self.t();
        match purpose {
            Purpose::KeyExchange => t.purpose_key_exchange,
            Purpose::Signature => t.purpose_signature,
            Purpose::Encryption => t.purpose_encryption,
            Purpose::Hash => t.purpose_hash,
            Purpose::Mac => t.purpose_mac,
            Purpose::KeyDerivation => t.purpose_key_derivation,
            Purpose::Unknown => t.purpose_unknown,
        }
    }

    /// The purpose of a finding and how sure the analyzer is of it:
    /// "hash (high confidence)", or "signature (inferred, medium confidence)"
    /// when the code does not state it. An unknown purpose has no confidence.
    pub fn purpose_of(self, finding: &Finding) -> String {
        let t = self.t();
        let purpose = self.purpose(finding.purpose);
        let Some(confidence) = finding.purpose_confidence else {
            return purpose.to_string();
        };
        let template = if finding.inferred_purpose().is_some() {
            t.purpose_inferred
        } else {
            t.purpose_stated
        };
        fill(
            template,
            &[
                ("purpose", &purpose),
                ("confidence", &self.confidence(confidence).to_lowercase()),
            ],
        )
    }

    /// The label of each of `groups`. They are read as one list, so only the
    /// first says "Replace with": "Replace with (signature, inferred)", then
    /// "If used for encryption". `finding` is the use they are for, if any.
    pub fn replace_with(self, groups: &[Replacements], finding: Option<&Finding>) -> Vec<String> {
        let t = self.t();
        let label = |(index, group): (usize, &Replacements)| {
            let purpose = self.purpose(group.purpose);
            if !group.fits {
                let template = if index == 0 {
                    t.replace_with_if
                } else {
                    t.if_used_for
                };
                return fill(template, &[("purpose", &purpose)]);
            }
            match finding {
                Some(finding) if groups.len() > 1 => {
                    if finding.inferred_purpose().is_some() {
                        format!("{} ({purpose}, {})", t.replace_with, t.inferred)
                    } else {
                        format!("{} ({purpose})", t.replace_with)
                    }
                }
                _ => t.replace_with.to_string(),
            }
        };
        groups.iter().enumerate().map(label).collect()
    }

    /// The name of an alternative, and what it needs to serve `purpose`:
    /// "ML-KEM with a symmetric cipher" for encryption.
    pub fn alternative(self, option: &Recommendation, purpose: Purpose) -> String {
        if option.with_cipher.contains(&purpose) {
            fill(self.t().with_cipher, &[("name", &option.name)])
        } else {
            option.name.clone()
        }
    }

    /// Lowercase name of an urgency, as in "high".
    pub fn urgency(self, urgency: Urgency) -> &'static str {
        let t = self.t();
        match urgency {
            Urgency::High => t.urgency_high,
            Urgency::Medium => t.urgency_medium,
            Urgency::Low => t.urgency_low,
            Urgency::None => t.urgency_none,
        }
    }

    /// Six-column badge for an urgency, as in " HIGH ".
    pub fn badge(self, urgency: Urgency) -> &'static str {
        let t = self.t();
        match urgency {
            Urgency::High => t.badge_high,
            Urgency::Medium => t.badge_medium,
            Urgency::Low => t.badge_low,
            Urgency::None => t.badge_none,
        }
    }

    pub fn nist_status(self, status: NistStatus) -> &'static str {
        let t = self.t();
        match status {
            NistStatus::Acceptable => t.status_acceptable,
            NistStatus::Deprecated => t.status_deprecated,
            NistStatus::LegacyUse => t.status_legacy_use,
            NistStatus::Disallowed => t.status_disallowed,
            NistStatus::NotApproved => t.status_not_approved,
        }
    }

    /// Translates the machine name of a NIST status (`acceptable`,
    /// `legacy_use`, ...); anything else is returned as is.
    pub fn nist_status_key(self, key: &str) -> String {
        NistStatus::ALL
            .into_iter()
            .find(|status| crate::report::nist_status_name(*status) == key)
            .map_or_else(
                || key.to_string(),
                |status| self.nist_status(status).to_string(),
            )
    }

    pub fn confidence(self, confidence: Confidence) -> &'static str {
        let t = self.t();
        match confidence {
            Confidence::Low => t.confidence_low,
            Confidence::Medium => t.confidence_medium,
            Confidence::High => t.confidence_high,
        }
    }

    /// "broken by Shor's algorithm", "no known quantum attack", ...
    pub fn attack_sentence(self, attack: &Attack) -> String {
        let t = self.t();
        match attack {
            Attack::Shor => fill(t.attack_broken_by, &[("attack", &t.attack_shor)]),
            Attack::Grover => fill(t.attack_weakened_by, &[("attack", &t.attack_grover)]),
            Attack::None => t.attack_none.to_string(),
            // The weakness predates quantum computers, so it gets its own sentence.
            Attack::Classical => t.attack_weak_classically.to_string(),
        }
    }

    pub fn on_off(self, on: bool) -> &'static str {
        if on { self.t().on } else { self.t().off }
    }
}

impl Lang {
    /// One line on the source files that were not analyzed, naming the
    /// languages with most files, or `None` when all of them were. `languages`
    /// has every language of the project, most files first, and `unreadable`
    /// is how many files in the analyzed ones could not be read.
    pub fn not_analyzed(
        self,
        languages: &[(Language, usize)],
        unreadable: usize,
    ) -> Option<String> {
        const NAMED: usize = 3;
        let t = self.t();
        let listed: Vec<_> = languages.iter().filter(|(l, _)| !is_analyzed(*l)).collect();
        let n = unreadable + listed.iter().map(|(_, count)| count).sum::<usize>();
        if n == 0 {
            return None;
        }
        let mut list: Vec<String> = listed
            .iter()
            .take(NAMED)
            .map(|(language, count)| format!("{} ({count})", language.label()))
            .collect();
        if listed.len() > NAMED {
            list.push(fill(t.ov_more_languages, &[("n", &(listed.len() - NAMED))]));
        }
        if unreadable > 0 {
            list.push(format!("{} ({unreadable})", t.unreadable));
        }
        let total: usize = languages.iter().map(|(_, count)| count).sum();
        Some(fill(
            t.not_analyzed_note,
            &[("n", &n), ("total", &total), ("list", &list.join(", "))],
        ))
    }
}

/// Fills `{name}` placeholders in a message.
pub fn fill(template: &str, args: &[(&str, &dyn Display)]) -> String {
    let mut text = template.to_string();
    for (name, value) in args {
        text = text.replace(&format!("{{{name}}}"), &value.to_string());
    }
    text
}

macro_rules! texts {
    ($($field:ident: $en:expr, $pt:expr;)*) => {
        /// Every message, in one language.
        pub struct Text {
            $(pub $field: &'static str,)*
        }
        const EN: Text = Text { $($field: $en,)* };
        const PT_BR: Text = Text { $($field: $pt,)* };
    };
}

texts! {
    // --- words used everywhere ---
    on: "on", "ativado";
    off: "off", "desativado";
    purpose_key_exchange: "key exchange", "troca de chaves";
    purpose_signature: "signature", "assinatura";
    purpose_encryption: "encryption", "cifragem";
    purpose_hash: "hash", "hash";
    purpose_mac: "message authentication", "autenticação de mensagem";
    purpose_key_derivation: "key derivation", "derivação de chaves";
    purpose_unknown: "unknown", "desconhecido";
    purpose_stated: "{purpose} ({confidence} confidence)", "{purpose} (confiança {confidence})";
    purpose_inferred: "{purpose} (inferred, {confidence} confidence)", "{purpose} (inferido, confiança {confidence})";
    urgency_high: "high", "alta";
    urgency_medium: "medium", "média";
    urgency_low: "low", "baixa";
    urgency_none: "none", "nenhuma";
    badge_high: " HIGH ", " ALTA ";
    badge_medium: " MED  ", " MÉDIA";
    badge_low: " LOW  ", " BAIXA";
    badge_none: " OK   ", " OK   ";
    status_acceptable: "acceptable", "aceitável";
    status_deprecated: "deprecated", "depreciado";
    status_legacy_use: "legacy use", "uso legado";
    status_disallowed: "disallowed", "proibido";
    status_not_approved: "not approved", "não aprovado";
    confidence_low: "Low", "Baixa";
    confidence_medium: "Medium", "Média";
    confidence_high: "High", "Alta";
    attack_shor: "Shor's algorithm", "algoritmo de Shor";
    attack_grover: "Grover's algorithm", "algoritmo de Grover";
    attack_none: "no known quantum attack", "nenhum ataque quântico conhecido";
    attack_broken_by: "broken by {attack}", "quebrado pelo {attack}";
    attack_weak_classically: "already weak against classical attacks", "já é fraco contra ataques clássicos";
    attack_weakened_by: "weakened by {attack}", "enfraquecido pelo {attack}";

    // --- text produced by the assessment ---
    ctx_harvest: "Traffic or data protected this way can be recorded today and decrypted once a quantum computer exists (harvest now, decrypt later).",
        "Tráfego ou dados protegidos assim podem ser gravados hoje e decifrados quando existir um computador quântico (colher agora, decifrar depois).";
    ctx_forge: "A quantum attacker able to recover private keys could forge signatures, which matters most for signatures that must stay trustworthy for years.",
        "Um atacante quântico capaz de recuperar chaves privadas poderia forjar assinaturas, o que pesa mais para assinaturas que precisam continuar confiáveis por anos.";
    advice_hybrid: "Use a hybrid scheme that combines the classical algorithm with ML-KEM, so security holds if either one is broken.",
        "Use um esquema híbrido que combine o algoritmo clássico com o ML-KEM, para que a segurança se mantenha se um dos dois for quebrado.";
    advice_signatures: "Migrate long-lived signatures first (certificates, firmware, signed archives). Post-quantum signatures and keys are much larger, so check size limits in protocols and storage.",
        "Migre primeiro as assinaturas de longa duração (certificados, firmware, arquivos assinados). Assinaturas e chaves pós-quânticas são bem maiores, então confira os limites de tamanho em protocolos e armazenamento.";
    advice_symmetric: "Prefer 256-bit symmetric keys and 256-bit or longer hash outputs.",
        "Prefira chaves simétricas de 256 bits e saídas de hash de 256 bits ou mais.";
    ctx_mac: "Used as a keyed MAC (HMAC), which does not depend on collision resistance, so this is less severe than the same hash used for digests or signatures.",
        "Usado como MAC com chave (HMAC), que não depende de resistência a colisões; por isso é menos grave que o mesmo hash usado em resumos ou assinaturas.";
    ctx_kdf: "Used to derive keys. The quantum speed-up here is Grover's, which a longer output and a stronger hash absorb.",
        "Usado para derivar chaves. O ganho quântico aqui é o do Grover, que uma saída mais longa e um hash mais forte absorvem.";
    advice_small_key: "A {bits}-bit key is already below the 2048-bit minimum for classical security (NIST SP 800-131A); replace it regardless of the quantum timeline.",
        "Uma chave de {bits} bits já está abaixo do mínimo de 2048 bits para a segurança clássica (NIST SP 800-131A); troque-a independentemente do cronograma quântico.";
    advice_unknown_purpose: "The purpose of this key could not be determined; check how it is used to choose between a key encapsulation mechanism (ML-KEM) and a signature scheme (ML-DSA).",
        "Não foi possível determinar para que serve esta chave; veja como ela é usada para escolher entre um mecanismo de encapsulamento de chaves (ML-KEM) e um esquema de assinatura (ML-DSA).";
    advice_uncertain_purpose: "The purpose of this key is not certain; confirm how it is used before choosing the replacement.",
        "O propósito desta chave não é certo; confirme como ela é usada antes de escolher o substituto.";

    // --- text and Markdown reports ---
    report_title: "agentq report for {root}", "Relatório do agentq para {root}";
    report_kb: "knowledge base: {version}", "base de conhecimento: {version}";
    report_files: "Files", "Arquivos";
    report_manifests: "Dependency manifests", "Manifestos de dependências";
    report_files_detected: "{n} file(s) detected in {root}", "{n} arquivo(s) detectado(s) em {root}";
    report_not_analyzed: "Languages listed but not analyzed yet", "Linguagens listadas, mas ainda não analisadas";
    report_unreadable: "Files that could not be read as text", "Arquivos que não puderam ser lidos como texto";
    not_analyzed_note: "{n} of {total} source file(s) not analyzed: {list}", "{n} de {total} arquivo(s) de código não analisado(s): {list}";
    unreadable: "unreadable", "ilegível";
    unreadable_manifests: "{n} dependency manifest(s) could not be read", "não foi possível ler {n} manifesto(s) de dependências";
    nothing_analyzed: "no source file could be analyzed, so finding nothing proves nothing; exiting with status 4",
        "nenhum arquivo de código pôde ser analisado, então não achar nada não prova nada; saindo com status 4";
    report_summary: "Summary", "Resumo";
    report_uses_found: "{n} cryptographic use(s) found", "{n} uso(s) de criptografia encontrado(s)";
    report_need_urgent: "{n} need urgent attention", "{n} precisam de atenção urgente";
    report_unassessed: "Not in the knowledge base (review by hand)", "Fora da base de conhecimento (revisar manualmente)";
    report_findings_ranked: "Findings (most urgent first)", "Achados (mais urgentes primeiro)";
    confidence_label: "confidence", "confiança";
    purpose_inferred_label: "purpose inferred", "inferência do propósito";
    why: "Why", "Por quê";
    replace_with: "Replace with", "Substituir por";
    replace_with_if: "Replace with, if used for {purpose}", "Substituir por, se usado para {purpose}";
    if_used_for: "If used for {purpose}", "Se usado para {purpose}";
    inferred: "inferred", "inferido";
    with_cipher: "{name} with a symmetric cipher", "{name} com uma cifra simétrica";
    implementations: "Implementations", "Implementações";
    note: "Note", "Nota";
    md_title: "agentq report", "Relatório do agentq";
    md_analyzed: "Analyzed", "Analisado";
    md_files_detected: "Files detected", "Arquivos detectados";
    md_uses_found: "Cryptographic uses found", "Usos de criptografia encontrados";
    md_knowledge_base: "Knowledge base", "Base de conhecimento";
    md_nist_status: "NIST status", "Status NIST";
    md_count: "Count", "Qtde";
    md_language: "Language", "Linguagem";
    md_share: "Share", "Participação";
    md_findings: "Findings", "Achados";
    md_urgency: "Urgency", "Urgência";
    md_algorithm: "Algorithm", "Algoritmo";
    md_purpose: "Purpose", "Propósito";
    md_key_size: "Key size", "Tamanho da chave";
    md_location: "Location", "Local";
    md_details: "Details", "Detalhes";
    md_library: "Library", "Biblioteca";
    md_confidence: "Confidence", "Confiança";
    md_at: "at", "em";

    // --- terminal interface: results ---
    tab_overview: "Overview", "Visão geral";
    tab_findings: "Findings", "Achados";
    header_info: "{files} file(s) · knowledge base {version}", "{files} arquivo(s) · base de conhecimento {version}";
    findings_title: "Findings ({n})", "Achados ({n})";
    hidden_by_filters: "{n} finding(s) hidden by the filters.\nPress s or c to change them.",
        "{n} achado(s) oculto(s) pelos filtros.\nAperte s ou c para mudá-los.";
    none_found: "No cryptographic use found.", "Nenhum uso de criptografia encontrado.";
    details_title: "Details", "Detalhes";
    nothing_selected: "Nothing selected.", "Nada selecionado.";
    label_urgency: "Urgency", "Urgência";
    label_algorithm: "Algorithm", "Algoritmo";
    label_quantum: "Quantum", "Quântico";
    label_nist_status: "NIST status", "Status NIST";
    label_purpose: "Purpose", "Propósito";
    label_key_size: "Key size", "Tam. chave";
    label_library: "Library", "Biblioteca";
    label_confidence: "Confidence", "Confiança";
    label_location: "Location", "Local";
    h_code: "Code", "Código";
    h_why: "Why it matters", "Por que importa";
    h_implementations: "Implementations", "Implementações";
    h_advice: "Advice", "Conselhos";
    footer_uses: "{n} use(s)", "{n} uso(s)";
    footer_status: "{n} {status}", "{n} {status}";
    footer_filters: "hide OK: {safe} · min confidence: {confidence}",
        "ocultar OK: {safe} · confiança mínima: {confidence}";
    key_select: "select", "selecionar";
    key_tabs: "tabs", "abas";
    key_scroll: "scroll", "rolar";
    key_hide_safe: "hide OK", "ocultar OK";
    key_confidence: "confidence", "confiança";
    key_rescan: "rescan", "reanalisar";
    key_browse: "browse", "pastas";
    key_language: "language", "idioma";
    key_help: "help", "ajuda";
    key_quit: "quit", "sair";
    key_back: "back", "voltar";
    status_rescanned: "Scanned again: {uses} use(s) in {files} file(s)",
        "Análise refeita: {uses} uso(s) em {files} arquivo(s)";
    status_no_finding: "No finding with that urgency", "Nenhum achado com essa urgência";

    // --- terminal interface: background work ---
    loading: "Analyzing {path}", "Analisando {path}";
    loading_hint: "Esc cancels · shift+l language · q menu", "Esc cancela · shift+l idioma · q menu";
    scanning: "Scanning…", "Analisando…";

    // --- terminal interface: help ---
    help_title: "Help", "Ajuda";
    help_select: "select a finding", "selecionar um achado";
    help_first_last: "first / last finding", "primeiro / último achado";
    help_scroll: "scroll the details", "rolar os detalhes";
    help_hide_safe: "hide or show uses with no urgency", "ocultar ou mostrar usos sem urgência";
    help_confidence: "cycle the minimum detection confidence", "alternar a confiança mínima da detecção";
    help_rescan: "scan the directory again", "analisar a pasta de novo";
    help_browse: "choose another project", "escolher outro projeto";
    help_tabs: "switch between overview and findings", "alternar entre visão geral e achados";
    help_mouse: "click tabs and findings, wheel to scroll", "clicar em abas e achados, roda para rolar";
    help_language: "switch the language", "trocar o idioma";
    help_close: "close this help", "fechar esta ajuda";
    help_quit: "back to the menu", "voltar ao menu";
    legend_high: "  HIGH  disallowed, not approved, or late by Mosca's inequality",
        "  ALTA  proibido, não aprovado, ou atrasado pela desigualdade de Mosca";
    legend_medium: "  MED   legacy use, or almost late by Mosca's inequality",
        "  MÉDIA uso legado, ou quase atrasado pela desigualdade de Mosca";
    legend_low: "  LOW   deprecated, or with a NIST deprecation date", "  BAIXA depreciado, ou com data de depreciação do NIST";
    legend_none: "  OK    acceptable to NIST, nothing scheduled", "  OK    aceitável pelo NIST, nada agendado";

    // --- terminal interface: overview ---
    ov_files: "Files", "Arquivos";
    ov_scanned: "scanned", "escaneados";
    ov_not_allowed: "Not allowed", "Não permitidos";
    ov_disallowed_or_not_approved: "disallowed or not approved", "proibidos ou não aprovados";
    ov_phasing_out: "Phasing out", "Em desuso";
    ov_deprecated_or_legacy: "deprecated or legacy use", "depreciados ou uso legado";
    ov_acceptable: "Acceptable", "Aceitáveis";
    ov_approved_by_nist: "approved by NIST", "aprovados pelo NIST";
    ov_by_urgency: "By urgency", "Por urgência";
    ov_top_algorithms: "Top algorithms", "Algoritmos mais usados";
    ov_review_first: "Review first", "Revisar primeiro";
    ov_languages: "Languages", "Linguagens";
    ov_not_analyzed: "not analyzed", "não analisada";
    ov_more_languages: "+{n} more", "+{n} outras";
    ov_none_to_show: "No cryptographic use to show.", "Nenhum uso de criptografia para mostrar.";
    ov_nothing: "Nothing to show.", "Nada para mostrar.";
    ov_no_sources: "No source files found.", "Nenhum arquivo-fonte encontrado.";

    needs_terminal: "the interactive interface needs a terminal; use --format for piped output",
        "a interface interativa precisa de um terminal; use --format para saída redirecionada";

    // --- terminal interface: folder browser ---
    br_title: "Choose a project to analyze", "Escolha um projeto para analisar";
    br_analyze: "Analyze this folder", "Analisar esta pasta";
    br_parent: "parent folder", "pasta acima";
    br_folders: "Folders ({n})", "Pastas ({n})";
    hint_node: "Node project", "Projeto Node";
    hint_git: "git repository", "repositório git";
    br_tip: "Folders marked Node project or git repository are good candidates.",
        "Pastas marcadas como projeto Node ou repositório git são boas candidatas.";
    cannot_open: "Cannot open {path}: {error}", "Não foi possível abrir {path}: {error}";
    br_move: "move", "mover";
    br_open: "open or analyze", "abrir ou analisar";
    br_back: "parent", "voltar";
    br_analyze_here: "analyze here", "analisar aqui";
    br_hidden: "hidden", "ocultas";
    br_home: "home", "início";
    br_click: "click once to select, again to open", "clique para selecionar, de novo para abrir";
    br_menu: "menu", "menu";

    // --- terminal interface: main menu ---
    menu_tagline: "Find quantum-vulnerable cryptography in your code",
        "Ache criptografia vulnerável a computadores quânticos";
    menu_browse: "Choose a project", "Escolher um projeto";
    menu_browse_hint: "browse folders", "navegar pelas pastas";
    menu_here: "Analyze this folder", "Analisar esta pasta";
    menu_settings: "Settings", "Configurações";
    menu_settings_hint: "language and logo", "idioma e logo";
    menu_schedule: "Scheduled scans", "Scans agendados";
    menu_schedule_hint: "run a scan at a set time", "rodar um scan em um horário";
    menu_history: "Scan history", "Histórico de scans";
    menu_history_hint: "open a saved scan", "abrir um scan salvo";
    menu_quit: "Quit", "Sair";
    menu_select: "select", "selecionar";
    menu_choose: "choose", "escolher";
    key_menu: "menu", "menu";

    // --- terminal interface: settings ---
    settings_title: "settings", "configurações";
    settings_language: "Language", "Idioma";
    settings_logo: "Logo", "Logo";
    settings_saved_in: "saved in", "salvo em";
    settings_drag: "drag the logo to turn it", "arraste o logo para girá-lo";
    key_change: "change", "alterar";

    // --- terminal interface: scheduled scans ---
    sched_title: "scheduled scans", "scans agendados";
    sched_empty: "Nothing scheduled. Press n to plan a scan.",
        "Nada agendado. Pressione n para planejar um scan.";
    sched_new_title: "new scan", "novo scan";
    sched_project: "Project", "Projeto";
    sched_time: "Time (HH:MM)", "Horário (HH:MM)";
    sched_repeat: "Repeat", "Repetir";
    sched_once: "Once", "Uma vez";
    sched_daily: "Daily", "Diário";
    sched_weekly: "Weekly", "Semanal";
    sched_bad_time: "Type the time as HH:MM, from 00:00 to 23:59.",
        "Digite o horário como HH:MM, de 00:00 a 23:59.";
    sched_bad_path: "That folder does not exist.", "Essa pasta não existe.";
    sched_added: "Scan scheduled for {time}", "Scan agendado para {time}";
    sched_removed: "Schedule removed", "Agendamento removido";
    sched_ran: "Scheduled scan finished: {project} ({uses} use(s))",
        "Scan agendado terminou: {project} ({uses} uso(s))";
    sched_skipped: "Scheduled scan skipped: {project} no longer exists",
        "Scan agendado ignorado: {project} não existe mais";

    // --- terminal interface: scan history ---
    hist_title: "scan history", "histórico de scans";
    hist_loading: "Loading...", "Carregando...";
    hist_empty: "No scans saved yet.", "Nenhum scan salvo ainda.";
    hist_date: "Date", "Data";
    hist_type: "Type", "Tipo";
    hist_manual: "Manual", "Manual";
    hist_scheduled: "Scheduled", "Agendado";
    hist_gone: "That scan is no longer saved.", "Esse scan não está mais salvo.";
    hist_unreadable: "That scan was saved by another version of agentq and cannot be opened.",
        "Esse scan foi salvo por outra versão do agentq e não pode ser aberto.";
    key_open: "open", "abrir";
    header_saved: "{files} file(s) · scan of {date}", "{files} arquivo(s) · scan de {date}";
    key_new: "new", "novo";
    key_delete: "delete", "apagar";
    key_next_field: "next field", "próximo campo";
    key_save: "schedule", "agendar";
    key_cancel: "cancel", "cancelar";
    logo_planet: "Planet", "Planeta";
    logo_lock: "Padlock", "Cadeado";
    logo_key: "Key", "Chave";
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_language_tags() {
        for (tag, lang) in [
            ("en", Lang::En),
            ("EN-us", Lang::En),
            ("pt", Lang::PtBr),
            ("pt-BR", Lang::PtBr),
            ("pt_BR", Lang::PtBr),
            ("pt_BR.UTF-8", Lang::PtBr),
        ] {
            assert_eq!(Lang::parse(tag), Some(lang), "{tag}");
        }
        assert_eq!(Lang::parse("fr"), None);
        assert_eq!(Lang::parse(""), None);
    }

    #[test]
    fn locales_pick_portuguese_or_fall_back_to_english() {
        assert_eq!(Lang::from_locale(Some("pt_BR.UTF-8")), Lang::PtBr);
        assert_eq!(Lang::from_locale(Some("PT_PT")), Lang::PtBr);
        assert_eq!(Lang::from_locale(Some("en_US.UTF-8")), Lang::En);
        assert_eq!(Lang::from_locale(Some("de_DE")), Lang::En);
        assert_eq!(Lang::from_locale(Some("C")), Lang::En);
        assert_eq!(Lang::from_locale(None), Lang::En);
    }

    #[test]
    fn the_other_language_toggles() {
        assert_eq!(Lang::En.other(), Lang::PtBr);
        assert_eq!(Lang::PtBr.other(), Lang::En);
        assert_eq!(Lang::En.other().other(), Lang::En);
    }

    #[test]
    fn placeholders_are_filled() {
        assert_eq!(
            fill("{n} of {m} {n}", &[("n", &1), ("m", &"two")]),
            "1 of two 1"
        );
        assert_eq!(fill("nothing", &[("n", &1)]), "nothing");
        assert_eq!(fill("{missing}", &[("n", &1)]), "{missing}");
    }

    #[test]
    fn badges_are_six_columns_wide_in_every_language() {
        for lang in [Lang::En, Lang::PtBr] {
            for urgency in [Urgency::High, Urgency::Medium, Urgency::Low, Urgency::None] {
                assert_eq!(
                    lang.badge(urgency).chars().count(),
                    6,
                    "{lang:?} {urgency:?}"
                );
            }
        }
    }

    #[test]
    fn every_template_has_the_same_placeholders_in_both_languages() {
        let placeholders = |text: &str| {
            let mut found: Vec<String> = text
                .split('{')
                .skip(1)
                .filter_map(|rest| rest.split_once('}').map(|(name, _)| name.to_string()))
                .collect();
            found.sort();
            found
        };
        let pairs = [
            (EN.purpose_stated, PT_BR.purpose_stated),
            (EN.purpose_inferred, PT_BR.purpose_inferred),
            (EN.replace_with_if, PT_BR.replace_with_if),
            (EN.if_used_for, PT_BR.if_used_for),
            (EN.with_cipher, PT_BR.with_cipher),
            (EN.report_title, PT_BR.report_title),
            (EN.report_kb, PT_BR.report_kb),
            (EN.report_files_detected, PT_BR.report_files_detected),
            (EN.report_uses_found, PT_BR.report_uses_found),
            (EN.report_need_urgent, PT_BR.report_need_urgent),
            (EN.header_info, PT_BR.header_info),
            (EN.findings_title, PT_BR.findings_title),
            (EN.hidden_by_filters, PT_BR.hidden_by_filters),
            (EN.footer_uses, PT_BR.footer_uses),
            (EN.footer_status, PT_BR.footer_status),
            (EN.footer_filters, PT_BR.footer_filters),
            (EN.status_rescanned, PT_BR.status_rescanned),
            (EN.ov_more_languages, PT_BR.ov_more_languages),
            (EN.sched_added, PT_BR.sched_added),
            (EN.sched_ran, PT_BR.sched_ran),
            (EN.sched_skipped, PT_BR.sched_skipped),
            (EN.header_saved, PT_BR.header_saved),
            (EN.br_folders, PT_BR.br_folders),
            (EN.cannot_open, PT_BR.cannot_open),
            (EN.attack_broken_by, PT_BR.attack_broken_by),
            (EN.attack_weakened_by, PT_BR.attack_weakened_by),
        ];
        for (en, pt) in pairs {
            assert_eq!(placeholders(en), placeholders(pt), "{en} / {pt}");
        }
    }

    #[test]
    fn a_purpose_says_how_sure_it_is_and_whether_it_was_inferred() {
        let mut finding = crate::report::fixtures::assessments()
            .into_iter()
            .map(|a| a.finding)
            .find(|finding| finding.purpose == Purpose::Signature)
            .unwrap();
        // The call states it.
        assert_eq!(Lang::En.purpose_of(&finding), "signature (high confidence)");
        assert_eq!(
            Lang::PtBr.purpose_of(&finding),
            "assinatura (confiança alta)"
        );

        finding.purpose_confidence = Some(Confidence::Medium);
        assert_eq!(
            Lang::En.purpose_of(&finding),
            "signature (inferred, medium confidence)"
        );
        assert_eq!(
            Lang::PtBr.purpose_of(&finding),
            "assinatura (inferido, confiança média)"
        );

        // Scans saved before this was recorded, and purposes nothing shows.
        finding.purpose_confidence = None;
        assert_eq!(Lang::En.purpose_of(&finding), "signature");
        finding.purpose = Purpose::Unknown;
        assert_eq!(Lang::En.purpose_of(&finding), "unknown");
    }

    #[test]
    fn only_the_first_group_of_alternatives_says_replace_with() {
        use Purpose::{Encryption, Signature};
        let labels = |purpose, confidence, lang: Lang| {
            let key = crate::report::fixtures::rsa_key(purpose, confidence, lang);
            lang.replace_with(&key.replacements(), Some(&key.finding))
        };
        assert_eq!(
            labels(Signature, Some(Confidence::High), Lang::En),
            ["Replace with"]
        );
        assert_eq!(
            labels(Signature, Some(Confidence::Medium), Lang::En),
            [
                "Replace with (signature, inferred)",
                "If used for key exchange",
                "If used for encryption"
            ]
        );
        assert_eq!(
            labels(Encryption, Some(Confidence::Low), Lang::PtBr),
            [
                "Substituir por (cifragem, inferido)",
                "Se usado para troca de chaves",
                "Se usado para assinatura"
            ]
        );
        // Nothing says how sure the purpose is, so it is not called inferred.
        assert_eq!(
            labels(Signature, None, Lang::En)[0],
            "Replace with (signature)"
        );
        assert_eq!(
            labels(Purpose::Unknown, None, Lang::En),
            [
                "Replace with, if used for key exchange",
                "If used for encryption",
                "If used for signature"
            ]
        );
    }

    #[test]
    fn attack_sentences_name_the_attack() {
        assert_eq!(
            Lang::En.attack_sentence(&Attack::Shor),
            "broken by Shor's algorithm"
        );
        assert_eq!(
            Lang::PtBr.attack_sentence(&Attack::Grover),
            "enfraquecido pelo algoritmo de Grover"
        );
        assert_eq!(
            Lang::PtBr.attack_sentence(&Attack::None),
            "nenhum ataque quântico conhecido"
        );
    }

    #[test]
    fn machine_nist_status_names_are_translated() {
        assert_eq!(Lang::PtBr.nist_status_key("legacy_use"), "uso legado");
        assert_eq!(Lang::En.nist_status_key("not_approved"), "not approved");
        assert_eq!(Lang::PtBr.nist_status_key("other"), "other");
    }

    #[test]
    fn files_not_analyzed_are_summed_up_in_one_line() {
        use Language::{CSharp, Go, Python, Ruby, Rust};
        assert_eq!(Lang::En.not_analyzed(&[], 0), None);
        assert_eq!(Lang::En.not_analyzed(&[(Python, 2)], 0), None);
        assert_eq!(
            Lang::En
                .not_analyzed(&[(Rust, 9), (Python, 3), (Go, 2)], 1)
                .as_deref(),
            Some("12 of 14 source file(s) not analyzed: Rust (9), Go (2), unreadable (1)")
        );
        let many = [(Rust, 9), (Go, 2), (CSharp, 1), (Ruby, 1)];
        assert_eq!(
            Lang::En.not_analyzed(&many, 0).as_deref(),
            Some("13 of 13 source file(s) not analyzed: Rust (9), Go (2), C# (1), +1 more")
        );
    }
}
