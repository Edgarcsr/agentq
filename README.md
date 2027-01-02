<p align="center">
  <img alt="agentq — Spot quantum-vulnerable cryptography" src="assets/banner/banner.png" />
</p>

# agentq

A proposed tool for analyzing source code, identifying uses of cryptography that may be vulnerable to quantum computing, and recommending post-quantum alternatives suited to the system's context.

> **Status:** this prototype implements source scanning, cryptography detection, risk assessment, and reports for JavaScript/TypeScript, Python, and Java. Evaluation on real repositories, the Go analyzer, and the final thesis remain in progress. The draft, in Portuguese, is in [`docs/tcc.md`](docs/tcc.md).

# Motivation

Sufficiently powerful quantum computers could compromise public-key cryptographic mechanisms in use today. Post-quantum cryptography aims to provide alternatives that resist these attacks and run on conventional computers. This field is the subject of research and standardization efforts by [NIST](https://www.nist.gov/pqc).

## Specific objectives

- Identify cryptographic algorithms, libraries, and calls in source code, in the languages supported by the tool.
- Analyze the purpose of each operation, such as key establishment or digital signatures.
- Explain the risks associated with the identified mechanisms.
- Recommend alternatives considering security, compatibility, and performance.
- Present the results in a report that developers can understand.

## Current prototype

The prototype runs the whole workflow for **JavaScript, TypeScript (Node.js), Python, and Java (JCA/JCE)** projects. Files in about 200 other languages (Go, C/C++, C#, Rust, PHP, Ruby, Kotlin, Swift, ...) are listed by the scanner but not analyzed yet, and the reports say which.

1. **Scan.** Walks a directory, respects `.gitignore`, skips dependency and build folders (`node_modules`, `vendor`, `target`, `build`, `dist`, `.next`, `coverage`, `Pods`, `.git`) and tests (folders such as `test`, `tests`, `__tests__`, `spec`, `e2e`, `fixtures`, and files such as `*.test.ts`, `*.spec.js`, `test_*.py`; `--include-tests` brings them back), and lists the source files in the languages it recognizes and the dependency manifests (`package.json`, `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`). Languages are recognized by file extension or name (`Dockerfile`), from a table in [`crates/engine/src/detect.rs`](crates/engine/src/detect.rs); for extensions with several uses, such as `.m` and `.h`, by how the file begins. Markup, style sheets and data formats (HTML, CSS, JSON, ...) are not listed.
2. **Detect.** Parses each JS/TS file (`.js`, `.jsx`, `.mjs`, `.cjs`, `.ts`, `.tsx`, `.mts`, `.cts`), each Python file, and each Java file (`.java`) with [tree-sitter](https://tree-sitter.github.io) and reports cryptographic calls with their location, algorithm, purpose, and key size when it can be read from the code. It follows imports, destructuring, aliases, constants, string concatenation, and template literals, and asynchronous code too (`util.promisify`, callbacks, `await`, `.then`), so `const { createHash: h } = require('node:crypto'); h('md5')` is found, while the same words in comments, strings, or shadowing parameters are not. It also reads TLS configuration (`tls`, `https` and `http2`): the cipher suites in `ciphers` (each names a key exchange, an authentication algorithm and a cipher), the curves in `ecdhCurve` (a hybrid such as `X25519MLKEM768` counts as post-quantum), `sigalgs` and `dhparam`. The Python analyzer resolves imports and aliases and applies rules for `cryptography`, PyCryptodome, PyNaCl, `rsa`, `ecdsa`, PyJWT, and `hashlib`; comments and strings are not treated as calls. The Java analyzer follows JDK imports, static imports, fully qualified names, constants, and instance aliases, and follows each generated key through variables (`pair = generator.generateKeyPair()`, `signer.initSign(pair.getPrivate())`) to infer its purpose.
3. **Read dependencies.** Packages that bring public-key cryptography (`elliptic`, `node-rsa`, `node-forge`, `tweetnacl`, `ethers`, ...), weak hashes (`md5`, `sha1`) or post-quantum algorithms (`@noble/post-quantum`) are reported from the manifests, listed in [`crates/engine/src/knowledge/packages.toml`](crates/engine/src/knowledge/packages.toml). A declared dependency is not a call, so it has `Medium` confidence (`Low` in `devDependencies` and `peerDependencies`), and `Low` when only a lockfile lists it, as a dependency of a dependency. JWT libraries (`jsonwebtoken`, `jose`, ...) take the algorithm as configuration, so they go to the list for manual review.
4. **Infer purpose.** An RSA or EC key pair does not say whether it signs, encrypts, or agrees on secrets. The purpose is inferred from the calls that receive the variable holding the key (`sign(null, data, privateKey)`, `publicEncrypt(publicKey, ...)`), with `medium` confidence. When no call receives it, other uses in the same file give a guess with `low` confidence. This confidence is about the purpose only and is reported apart from the confidence of the detection, which stays the same: the call that creates the key is just as certain. `--min-confidence` looks only at the detection. In Python the inference follows direct assignments, tuple unpacking and `public_key()` aliases, and a reassignment invalidates the earlier binding of the key (but not of a string constant, see [Known limitations](#known-limitations)). In Java it follows the key from the generator to `initSign`, `initVerify`, `init` or `doPhase`. Purposes are key exchange, encryption, signature, hash, message authentication (HMAC) and key derivation (PBKDF2, HKDF).
5. **Assess.** Each finding is matched against a knowledge base ([`crates/engine/src/knowledge/algorithms.toml`](crates/engine/src/knowledge/algorithms.toml), 34 algorithms) that records what threatens it (Shor, Grover, or a classical weakness such as MD5's collisions), its NIST status, its NIST transition dates and the alternatives. The urgency is the highest of what the status, the dates and Mosca's inequality give. When the code states the purpose, only the alternatives that fit it are listed. When the purpose was inferred, the ones that fit come first, followed by the ones for each other purpose the algorithm can have, since the inference may be wrong. When the purpose is unknown, each possible purpose is listed with the alternatives that fit it. A `node:crypto` call that names an algorithm missing from the knowledge base is listed apart for manual review, as are the JWT libraries of step 3. The other rules (Web Crypto, `crypto-js`, TLS, Python and Java) leave out what they do not recognize, without a warning.
6. **Report.** Text, JSON, or Markdown, most urgent first, plus [SARIF and CBOM](#in-ci-sarif-cbom-and---fail-on) for pipelines and audits.

### How it works

Each language is a separate track (an analyzer behind the same `Analyzer` trait) that feeds a shared assessment and report stage. JS/TS, Python, and Java analyzers are implemented; Go remains planned. Every interface runs this same pipeline, so Java findings also appear in background scans, overview charts, translated advice, and filtered results.

They also share the years of Mosca's inequality, so the same use has the same urgency in all of them. The defaults are 10 for confidentiality, 3 for authenticity and 5 for the migration. To change them everywhere, save them in `~/.agentq/config.toml`:

```toml
[mosca]
confidentiality_years = 10
authenticity_years = 3
migration_years = 5
```

For one run, `--confidentiality-years`, `--authenticity-years` and `--migration-years` override the saved years, in a report and with `--tui`, and an MCP call can send its own. Scheduled scans always use the saved years and leave tests out, whichever interface runs them. A scan already in the history keeps the urgency it had; scan again to update it.

```mermaid
flowchart TD
    start(["agentq PATH"]) --> scan["Scan<br/>respect .gitignore, skip node_modules, dist, build..."]
    scan --> route{"Language of<br/>each file"}

    route -->|"JS / TS<br/>.js .jsx .mjs .cjs .ts .tsx .mts .cts"| parse
    route -->|"Python<br/>.py"| pyparse["Parse<br/>tree-sitter Python"]
    route -->|"Java<br/>.java"| jparse
    route -->|"Other languages"| pending["Listed only,<br/>not analyzed"]

    subgraph jstrack ["JS/TS track"]
        direction TB
        parse["Parse<br/>tree-sitter: JavaScript, TypeScript or TSX"] --> bind["Bindings<br/>follow require, import, aliases, constants"]
        bind --> rules["Rules per library<br/>node:crypto, Web Crypto, jsonwebtoken, jose,<br/>node-forge, noble, libsodium, ..."]
        rules --> raw["Findings<br/>file, line, algorithm, purpose, key size, confidence"]
        raw --> infer["Infer purpose<br/>RSA/EC keys: the calls that receive the key variable,<br/>else a low-confidence guess from the file"]
    end

      subgraph pytrack["Python track"]
        direction TB
        pyparse --> pybind["Bindings<br/>resolve imports, aliases, constants and key assignments"]
        pybind --> pyrules["Rules per library<br/>cryptography, PyCryptodome, PyNaCl,<br/>rsa, ecdsa, PyJWT, hashlib"]
        pyrules --> pyfindings["Shared findings<br/>algorithm, purpose, size and confidence"]
      end

    subgraph javatrack ["Java track"]
        direction TB
        jparse["Parse<br/>tree-sitter: Java"] --> jbind["Bindings and values<br/>imports, scopes, constants, instance aliases"]
        jbind --> jrules["JCA/JCE rules<br/>factories, initialization, secret-key specifications"]
        jrules --> jraw["Findings<br/>file, line, algorithm, purpose, key size, confidence"]
        jraw --> jinfer["Infer purpose<br/>RSA/EC keys: follow the key variable to initSign, init, doPhase,<br/>else a low-confidence guess from the file"]
    end

    infer --> assess["Assess<br/>knowledge base: threat, NIST status,<br/>urgency, alternatives by purpose"]
      pyfindings --> assess
    jinfer --> assess
    assess --> filter["Filters<br/>--min-confidence, --hide-safe"]
    filter --> report["Report, most urgent first<br/>text, JSON, Markdown, SARIF or CBOM"]
    pending --> report

    corpus[("Annotated corpora<br/>eval/corpus/node, python and java")] -.->|"cargo run --bin eval"| metrics["Precision, recall, F1<br/>vs keyword and lexical baselines"]
    infer -.-> metrics
    jinfer -.-> metrics
```

Recognized JS/TS APIs: Node.js `crypto`, Web Crypto (`crypto.subtle`), `jsonwebtoken`, `jose`, `node-forge`, `node-rsa`, `elliptic`, `tweetnacl`, `@noble/curves`, `@noble/ed25519`, `@noble/secp256k1`, `crypto-js`, `jsrsasign`, `openpgp`, and `libsodium`. Post-quantum usage (`ml-kem`, `ml-dsa`, `slh-dsa` in `node:crypto` and `@noble/post-quantum`) is reported as safe.

Recognized Java APIs: JCA/JCE `MessageDigest`, `Mac`, `Signature`, `Cipher`, `KeyPairGenerator`, `KeyFactory`, `KeyAgreement`, `KeyGenerator`, `KEM`, `SecretKeyFactory` (PBKDF2), and `SecretKeySpec`. Named algorithms include RSA (including PSS and OAEP), DSA, EC/ECDSA/ECDH, DH, Ed25519, X25519, AES, Triple DES, ChaCha20, MD5, SHA-1, SHA-2, SHA-3, ML-KEM, ML-DSA, and SLH-DSA. Provider overloads such as `Signature.getInstance("SHA256withRSA", "BC")` use the same rules; the analyzer does not load the provider. Java analysis uses the existing Rust/tree-sitter dependencies and does not require a JDK, Maven, or Gradle.

Java key sizes are read from `initialize`, `init`, named curve specifications, or `SecretKeySpec` byte lengths. Generic AES transformations are assessed only when the key size is resolved from the associated key; the analyzer does not assume provider defaults. See the [Java implementation guide (Portuguese)](docs/java-analyzer.md) for examples, integration details, and limitations.

### Project layout

The analysis is a library with no interface code; every front end is a client of it.

| Crate | What it holds |
| --- | --- |
| [`crates/engine`](crates/engine) | Scan, parse, the per-language analyzers, purpose inference, the knowledge base, assessment and the report formats |
| [`crates/store`](crates/store) | What the interfaces keep in `~/.agentq`: settings, recent projects, scheduled scans and saved analyses |
| [`crates/cli`](crates/cli) | The `agentq` command |
| [`crates/tui`](crates/tui) | The terminal interface (ratatui) |
| [`crates/mcp`](crates/mcp) | The `agentq-mcp` server, so AI agents can scan a project and ask about an algorithm over MCP |
| [`crates/gui`](crates/gui) | The desktop interface (GPUI), left out of the default build |
| [`crates/eval`](crates/eval) | The evaluation harness and its keyword and lexical baselines |

# MCP

`agentq-mcp` speaks the Model Context Protocol on stdin and stdout. It offers two tools: `scan` (a directory in, the JSON report out, with the saved Mosca years unless the call sends others) and `explain_algorithm`. To register it with an agent such as Claude Code:

```sh
claude mcp add agentq -- cargo run -q --bin agentq-mcp
```

# Usage
```sh
cargo run --bin agentq -- <directory>                      # defaults to the current directory
cargo run --bin agentq -- <directory> --format markdown    # text (default), json, markdown, sarif, or cbom
cargo run --bin agentq -- <directory> -o report.json -f json
cargo run --bin agentq -- <directory> --hide-safe --min-confidence medium
cargo run --bin agentq -- --tui                            # pick a project, then browse the findings
cargo run --bin agentq -- <directory> --tui                # browse the findings of a project
cargo run --bin agentq -- samples/node-shop --tui          # try it on the bundled sample shop
cargo run --bin agentq -- tests/fixtures/java_crypto --tui --lang pt-BR   # try the Java examples
```

The interactive interface (`--tui`, built with [ratatui](https://ratatui.rs)) has two pages, switched with `1`, `2` or `Tab`:

- **Overview**: files scanned, how many uses are not allowed, phasing out or acceptable to NIST, a chart by urgency, the most used algorithms, the files to review first and the language share. Click an urgency to jump to its first finding. The NIST status is not the quantum risk: RSA and the NIST curves are still acceptable today, so they count as acceptable even when their urgency is high.
- **Findings**: the list on the left, most urgent first, and the selected one on the right: what the code does, why it is a risk, and what to replace it with.

Run `cargo run --bin agentq -- --tui` **without a path** to pick the project in a folder browser (folders with a `package.json` or a `.git` are marked); press `b` at any time to choose another one.

**Scan history** (`h` in the menu) lists the saved scans of every project, newest first, with what started each one (`Scheduled` or `Manual`) and its counts by urgency. `Enter` opens one as it was, `Esc` goes back to the list, and `r` scans the folder again. Every scan that finishes in the terminal or desktop interface is saved in `~/.agentq/history`, shared by both, and the 20 newest of each project are kept. Cancelled scans and plain command-line runs are not saved. Scans saved before the label existed show a dash.

Keys: `shift+l` switch the language, `↑↓`/`jk` select, `PgUp`/`PgDn` scroll the details, `s` hide safe uses, `c` cycle the minimum detection confidence, `r` scan again, `b` browse for another project, `?` help, `q` quit. The mouse works too: click tabs and findings, use the wheel to scroll, and in the browser click a folder once to select it and again to open it.

Example, scanning a test fixture:

```text
agentq report for tests/fixtures/node_crypto
knowledge base: 2026-12

Files
JS/TS    100.0%  tests/fixtures/node_crypto/server.js
JS/TS    100.0%  tests/fixtures/node_crypto/session.ts

2 file(s) detected in tests/fixtures/node_crypto

Summary
  5 cryptographic use(s) found
     4 acceptable
     1 deprecated
     3 need urgent attention

Findings (most urgent first)

[HIGH] RSA (encryption) 2048-bit tests/fixtures/node_crypto/server.js:3:35  (confidence: High, purpose inferred: Medium)
    crypto.generateKeyPairSync('rsa', {
    Why: Security rests on integer factoring, which Shor's algorithm solves in polynomial time on a large enough quantum computer. Larger keys do not help. Traffic or data protected this way can be recorded today and decrypted once a quantum computer exists (harvest now, decrypt later).
    Replace with (encryption, inferred): ML-KEM (CRYSTALS-Kyber) with a symmetric cipher
    If used for key exchange: ML-KEM (CRYSTALS-Kyber)
    If used for signature: ML-DSA (CRYSTALS-Dilithium), SLH-DSA (SPHINCS+)
    Note: Use a hybrid scheme that combines the classical algorithm with ML-KEM, so security holds if either one is broken.
    Note: RSA-2048 signatures are 256 bytes; ML-DSA-65 signatures are 3309 bytes and public keys 1952 bytes. Key transport and RSA encryption are replaced by ML-KEM (a KEM, used together with a symmetric cipher for the data); signatures by ML-DSA or SLH-DSA. For firmware and software signing, the stateful LMS and XMSS schemes (SP 800-208) are also approved, but need strict state management.
    Note: The purpose of this key is not certain; confirm how it is used before choosing the replacement.
```

The analysis runs in the background, so a big folder never freezes the screen: a spinner is shown while it runs, `Esc` cancels, and `r` scans again while the current results stay visible. `Ctrl-C` quits from anywhere.

The interface is structured like a [Bubble Tea](https://github.com/charmbracelet/bubbletea) program: one model (`Tui`), messages (`Msg`: a key, a mouse event, a tick, a finished scan), a single `update` that changes the state and asks for work as commands (`Cmd`), and a `render` that only draws. The runtime runs the commands on threads and feeds their results back as messages, which keeps all the logic testable without a terminal.

### In CI: SARIF, CBOM and `--fail-on`

Two more formats are meant for pipelines and audits:

- `--format sarif` writes [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html), which GitHub code scanning and most CI tools read. Only uses that need action are reported (urgency low or higher, level `note`, `warning` or `error`); safe uses are left out, and cryptography whose algorithm cannot be identified (a JWT library, for instance) is a `note` to review. Paths are relative to the analyzed folder, each rule carries a `security-severity`, and each result has a fingerprint that does not change when the code moves up or down. Languages that were not analyzed and files that could not be read are warnings about the run (`toolExecutionNotifications`), not alerts.
- `--format cbom` writes a [CycloneDX 1.6](https://cyclonedx.org/capabilities/cbom/) cryptographic bill of materials: one `cryptographic-asset` per algorithm, key size and purpose in use, with the primitive, the classical and NIST quantum security levels when they are known, and every place it was found as evidence. It is an inventory, so post-quantum and safe uses are listed too. Uses listed for manual review are not in it. When some files were not analyzed, the inventory is marked `incomplete` and its properties say which languages and files.

`--fail-on high|medium|low` makes `agentq` exit with status 3 when a use at least that urgent is found, after `--min-confidence` and `--hide-safe` have filtered the list; the report is still written. It cannot be combined with `--tui`. It exits with status 4 when there are source files but none could be analyzed, because of their language or because they could not be read. When only some were not analyzed it still exits with status 0 and says on standard error how many and in which languages. Uses listed for manual review do not count, so status 0 does not prove that a project is clean.

```yaml
# .github/workflows/pqc.yml (excerpt)
- run: cargo run --release --bin agentq -- . --format sarif -o agentq.sarif --fail-on high
  continue-on-error: true
- uses: github/codeql-action/upload-sarif@v3
  with: { sarif_file: agentq.sarif }
```

### Desktop interface (experimental)

A desktop app built with [GPUI](https://www.gpui.rs) and [gpui-kit](https://crates.io/crates/gpui-kit) sits on top of the same analysis. It is a separate crate (`crates/gui`), left out of the default build so the CLI and the terminal interface stay light, and it needs a recent stable Rust (1.100 or later).

```sh
cargo run --release -p gui              # start screen
cargo run --release -p gui -- ./my-app  # open a project
```

- **Projects:** a table of the folders you opened, with a status (pending, running, done), colored counts by urgency and when they were last scanned. The kind of project (Node.js, TypeScript, Python, Go...) is shown with its icon, and the full path is a tooltip.
- **Dashboard and findings:** one tab each per project. The dashboard has a verdict, a donut by urgency, what to migrate first, and bars by algorithm, purpose and file. The findings tab is a list with a resizable explanation pane.
- **Scheduled scans:** plan any number of scans for later, once or repeating daily or weekly. They wait as pending and run while the app is open.
- **Saved scans:** the dates under a project in the sidebar open its earlier scans, each labeled scheduled or manual.
- **Language:** English or Brazilian Portuguese, from the footer of the sidebar. Recents and schedules are kept in `~/.agentq/recent.toml` and `~/.agentq/schedule.toml`.

The project icons come from [React Symbols](https://react-symbols.dev) (MIT); see `assets/icons/LICENSE-react-symbols`.

### Language

The interface and the reports are available in English and Brazilian Portuguese. The language comes from `--lang en|pt-BR`, or else from the `LC_ALL`, `LC_MESSAGES` or `LANG` environment variables (`pt_BR.UTF-8` gives Portuguese, all empty give English). In the terminal interface, `shift+l` switches it on the fly.

```sh
cargo run --bin agentq -- samples/node-shop --lang pt-BR
cargo run --bin agentq -- samples/node-shop --tui --lang pt-BR
```

JSON output keeps its field names and machine values (`urgency`, `purpose`, ...) in every language and only translates the prose, with a `language` field saying which. The descriptions of each algorithm come from the knowledge base, which has both languages.

### Evaluation

`cargo run --bin eval` scores agentq on the annotated Node corpus (`eval/corpus/node`, markers like `// @expect md5:hash`) and compares it with keyword search. Run the separate Python pilot with `cargo run --bin eval -- eval/corpus/python`; Python markers use `# @expect`. Reports are saved in [`eval/results`](eval/results):

| | Precision | Recall | F1 |
| --- | ---: | ---: | ---: |
| agentq | 100.0% | 97.1% | 98.6% |
| keyword search | 59.4% | 54.3% | 56.7% |

The Python corpus has three synthetic files and two annotated uses. Its report compares the semantic analyzer, keyword search, and the legacy line-based Python scanner kept only as an evaluation baseline:

| Python pilot | Precision | Recall | F1 |
| --- | ---: | ---: | ---: |
| agentq | 100.0% | 100.0% | 100.0% |
| Python lexical baseline | 66.7% | 100.0% | 80.0% |
| keyword search | 40.0% | 100.0% | 57.1% |

These tiny, author-written corpora are regression checks, not evidence of performance on unseen or real-world code. The Python lexical scanner is not part of product analysis. Validation on real repositories is still to do.

agentq is also compared with [qScan](https://github.com/quantakrypto/pqc-tools), a lexical scanner, on each other's corpus ([`eval/external`](eval/external)). On qScan's corpus, written without looking at either tool, agentq finds 9 of 22 JS uses against the 21 qScan publishes; part of the gap was scope (TLS configuration, SSH keys, dependency manifests); those numbers were taken before TLS configuration and dependency manifests were supported. On agentq's corpus both find 22 of 23 public-key uses, and agentq gets the algorithm family and the purpose right more often. Sections 6.5 and 6.6 of [`docs/tcc.md`](docs/tcc.md) discuss both results.

Java has a separate annotated corpus at [`eval/corpus/java`](eval/corpus/java), with 8 files and 49 expected uses. Run `cargo run --bin eval -- eval/corpus/java`. Results are saved in [`eval/results/java.md`](eval/results/java.md):

| | Precision | Recall | F1 |
| --- | ---: | ---: | ---: |
| agentq | 100.0% | 95.9% | 97.9% |
| keyword search | 54.3% | 38.8% | 45.2% |

The Java analyzer locates 47 uses with the correct purpose in all 47 cases, including `KeyFlow.java`, where two RSA and two EC keys in one file are told apart only by the variables that carry them. The two misses require resolving a method's return value or a runtime configuration. These are synthetic regression measurements, subject to the same limitations as the Node corpus.

### Known limitations

- Name resolution is file-local; algorithms chosen at runtime (configuration, values passed through functions) are not reported. JS/TS scoping only considers function parameters; Java also considers lexical blocks, local declarations, fields, and type declarations. In JS/TS and Python, a constant declared twice in one file, for example in two functions, keeps its first value everywhere, and so does a Python string that is reassigned. The wrong algorithm is then reported, with high confidence.
- JS/TS calls on values returned by other calls (`key.sign(...)` on a generated key) are not tracked. Java follows selected factory, initialization, and key-generation relationships, rather than arbitrary method calls.
- Purpose inference follows the key by variable name within one file, including the parameters of a Node callback and of a promise's `.then`; in Python it follows direct assignments, tuple unpacking and `public_key()` aliases; in Java it follows local declarations and fields from the generator to the operation. It does not follow it through other function parameters, object fields, arbitrary transformations or other files. Unrelated keys in one file can influence each other.
- TLS options are read only when they are literal strings; protocol versions (`minVersion`, `secureProtocol`) and certificates are not examined. Dependency manifests are read for npm projects only.
- Java size inference requires consistent initialization in the factory's straight-line block. Conditional, conflicting, or unknown initialization leaves the size unresolved. Generic AES with unresolved key size is omitted because the knowledge base assesses specific AES variants.
- Java analysis does not resolve other source files, inherited members, reflection, text blocks, Unicode escape preprocessing, or direct third-party cryptographic APIs. Its rules do not recognize every algorithm of the knowledge base: DES, RC4, Blowfish, Ed448, X448, SHA-224 and SHA-512/224, for example, are omitted without a warning. The generic names `EdDSA` and `XDH` are recognized only in a `KeyPairGenerator` initialized with an explicit curve.
- Python has the same gap for DES, RC4, Blowfish, Ed448 and X448, and `crypto-js` for DES and RC4.
- The list for manual review is in the text, JSON, Markdown and SARIF reports. The terminal and desktop interfaces do not show it, so a project with nothing else looks as if it had no cryptography.
- JavaScript, TypeScript, Python, and Java are analyzed; the other languages are only listed, so a project in them gives no findings. Every report format, the terminal interface and the desktop app say which languages were not analyzed. Source files are read as UTF-8, UTF-16 (with a byte order mark) or Latin-1; one that is not text is listed as unreadable.

## Next steps

- [ ] Review the literature on post-quantum cryptography and code analysis.
- [ ] Define the research problem and evaluation criteria for the final project.
- [x] Define the languages, libraries, and algorithms within the initial scope (JS/TS first).
- [x] Choose the analysis approach and technologies for the prototype (tree-sitter and a rule-based knowledge base).
- [x] Infer the purpose of each use, assess risk, and recommend post-quantum alternatives.
- [x] Produce the report (text, JSON, Markdown).
- [x] Evaluate the prototype on an annotated synthetic corpus.
- [ ] Evaluate it on real open-source Node repositories, with manual validation.
- [ ] Compare it with existing tools on real repositories (first runs against qScan in [`eval/external`](eval/external)).
- [x] Add the Python analyzer to the shared analyzer, assessment, and report pipeline.
- [x] Add a Java analyzer for JCA/JCE with tests and an annotated evaluation corpus.
- [ ] Add an analyzer for Go.
- [ ] Document the results, limitations, and opportunities for future development.

## Team

- Edgar Camacho Seabra Ribeiro
- Henrico Birochi
- Nicholas Birochi
- Vítor Agostino Braghittoni

## Initial references

- [NIST — Post-Quantum Cryptography](https://www.nist.gov/pqc)
- [NCCoE — Migration to Post-Quantum Cryptography](https://www.nccoe.nist.gov/applied-cryptography/migration-to-pqc)
