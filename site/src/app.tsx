import { ArrowDownToLine, ArrowUpRight, LockKeyhole } from "lucide-react";
import { useEffect, useState } from "react";

import { DitheredLock } from "@/components/dithered-lock";
import { Button } from "@/components/ui/button";
import { content, REPO } from "@/content";
import type { Lang } from "@/content";
import { useLatestRelease } from "@/hooks/use-latest-release";
import type { Asset, Release } from "@/hooks/use-latest-release";

type Os = "mac" | "windows" | "linux";

interface Target {
  os: Os;
  label: string;
  file: string;
}

// The archives that .github/workflows/release.yml publishes.
const TARGETS: Target[] = [
  {
    file: "agentq-macos-arm64.tar.gz",
    label: "macOS (Apple silicon)",
    os: "mac",
  },
  { file: "agentq-macos-x64.tar.gz", label: "macOS (Intel)", os: "mac" },
  { file: "agentq-windows-x64.zip", label: "Windows (x64)", os: "windows" },
  { file: "agentq-linux-x64.tar.gz", label: "Linux (x64)", os: "linux" },
];

const OS_NAMES: Record<Os, string> = {
  linux: "Linux",
  mac: "macOS",
  windows: "Windows",
};

const detectOs = (): Os | null => {
  const agent = navigator.userAgent.toLowerCase();
  if (agent.includes("mac")) {
    return "mac";
  }
  if (agent.includes("win")) {
    return "windows";
  }
  if (agent.includes("linux") && !agent.includes("android")) {
    return "linux";
  }
  return null;
};

const STORAGE_KEY = "agentq-site-lang";

const initialLang = (): Lang => {
  try {
    const saved = localStorage.getItem(STORAGE_KEY);
    if (saved === "en" || saved === "pt") {
      return saved;
    }
  } catch {
    // Storage blocked: fall through to the browser language.
  }
  return navigator.language.toLowerCase().startsWith("pt") ? "pt" : "en";
};

const assetFor = (release: Release, file: string): Asset | undefined =>
  release.state === "ready"
    ? release.assets.find((asset) => asset.name === file)
    : undefined;

type Tone = "plain" | "dim" | "accent" | "strong";

const TONES: Record<Tone, string> = {
  accent: "text-primary",
  dim: "text-muted-foreground",
  plain: "",
  strong: "font-semibold text-primary",
};

// Real output for tests/fixtures/node_crypto, shortened (see the README).
const SAMPLE: { text: string; tone?: Tone }[][] = [
  [{ text: "$ agentq tests/fixtures/node_crypto", tone: "dim" }],
  [
    { text: "[HIGH]", tone: "strong" },
    {
      text: " RSA (encryption) 2048-bit tests/fixtures/node_crypto/server.js:3:35 ",
    },
    { text: "(confidence: High, purpose inferred: Medium)", tone: "dim" },
  ],
  [{ text: "    crypto.generateKeyPairSync('rsa', {", tone: "dim" }],
  [
    {
      text: "    Why: Security rests on integer factoring, which Shor's algorithm solves",
    },
  ],
  [
    {
      text: "    in polynomial time on a large enough quantum computer. Larger keys do not help.",
    },
  ],
  [
    { text: "    Replace with (encryption, inferred):", tone: "accent" },
    { text: " ML-KEM (CRYSTALS-Kyber) with a symmetric cipher" },
  ],
  [
    {
      text: "    If used for key exchange: ML-KEM (CRYSTALS-Kyber)",
      tone: "dim",
    },
  ],
  [
    {
      text: "    If used for signature: ML-DSA (CRYSTALS-Dilithium), SLH-DSA (SPHINCS+)",
      tone: "dim",
    },
  ],
];

const BUILD_FROM_SOURCE = `git clone ${REPO}.git
cd agentq
cargo run --release --bin agentq -- <project>`;

export const App = () => {
  const [lang, setLang] = useState<Lang>(initialLang);
  const release = useLatestRelease();
  const os = detectOs();
  const t = content[lang];

  useEffect(() => {
    document.documentElement.lang = lang === "pt" ? "pt-BR" : "en";
    try {
      localStorage.setItem(STORAGE_KEY, lang);
    } catch {
      // Remembering the language is a convenience; ignore blocked storage.
    }
  }, [lang]);

  const primaryTarget = TARGETS.find((target) => target.os === os);
  const primaryAsset = primaryTarget
    ? assetFor(release, primaryTarget.file)
    : undefined;
  const checksums = assetFor(release, "SHA256SUMS.txt");

  // Until the first release, the button leads to the build instructions and
  // says so, instead of promising a download.
  let primaryLabel = t.hero.download;
  if (release.state === "none") {
    primaryLabel = t.download.fromSource;
  } else if (os) {
    primaryLabel = t.hero.downloadFor(OS_NAMES[os]);
  }

  return (
    <div className="bg-background text-foreground min-h-svh">
      <header className="mx-auto flex max-w-6xl items-center justify-between px-4 py-5 sm:px-6">
        <a
          className="flex items-center gap-2 text-lg font-semibold"
          href="#top"
        >
          <LockKeyhole aria-hidden className="text-primary size-5" />
          agentq
        </a>
        <nav className="flex items-center gap-1 text-sm">
          <a
            className="text-muted-foreground hover:text-foreground hidden rounded-md px-3 py-2 sm:block"
            href="#how"
          >
            {t.nav.how}
          </a>
          <a
            className="text-muted-foreground hover:text-foreground hidden rounded-md px-3 py-2 sm:block"
            href="#download"
          >
            {t.nav.download}
          </a>
          <a
            className="text-muted-foreground hover:text-foreground rounded-md px-3 py-2"
            href={REPO}
          >
            {t.nav.source}
          </a>
          <fieldset className="ml-2 flex rounded-lg border p-0.5">
            <legend className="sr-only">Language</legend>
            {(["en", "pt"] as const).map((option) => (
              <button
                aria-pressed={lang === option}
                className="text-muted-foreground aria-pressed:bg-muted aria-pressed:text-foreground rounded-md px-2 py-1 text-xs"
                key={option}
                onClick={() => setLang(option)}
                type="button"
              >
                {option === "en" ? "EN" : "PT"}
              </button>
            ))}
          </fieldset>
        </nav>
      </header>

      <main id="top">
        <section className="mx-auto grid max-w-6xl items-center gap-10 px-4 pt-10 pb-16 sm:px-6 md:grid-cols-[1.2fr_1fr] md:pt-16">
          <div>
            <h1 className="text-4xl leading-[1.05] font-semibold tracking-tight text-balance sm:text-5xl lg:text-6xl">
              {t.hero.title}
            </h1>
            <p className="text-muted-foreground mt-6 max-w-xl text-lg text-pretty">
              {t.hero.lead}
            </p>
            <div className="mt-8 flex flex-wrap gap-3">
              <Button asChild className="h-11 px-5 text-base" size="lg">
                <a href={primaryAsset?.url ?? "#download"}>
                  <ArrowDownToLine data-icon="inline-start" />
                  {primaryLabel}
                </a>
              </Button>
              <Button
                asChild
                className="h-11 px-5 text-base"
                size="lg"
                variant="outline"
              >
                <a href={REPO}>
                  {t.hero.source}
                  <ArrowUpRight data-icon="inline-end" />
                </a>
              </Button>
            </div>
            <p className="text-muted-foreground mt-4 text-sm">
              {t.hero.platforms}
            </p>
          </div>
          <DitheredLock className="mx-auto aspect-square w-full max-w-60 sm:max-w-sm md:max-w-md" />
        </section>

        <section className="mx-auto max-w-6xl px-4 pb-24 sm:px-6">
          <figure>
            <div className="bg-card overflow-hidden rounded-xl border">
              <div className="flex items-center gap-2 border-b px-4 py-3">
                <span className="bg-muted size-3 rounded-full" />
                <span className="bg-muted size-3 rounded-full" />
                <span className="bg-muted size-3 rounded-full" />
                <span className="text-muted-foreground ml-2 text-xs">
                  agentq
                </span>
              </div>
              <pre className="overflow-x-auto p-5 font-mono text-[13px] leading-relaxed sm:text-sm">
                <code>
                  {SAMPLE.map((line) => (
                    <span
                      className="block"
                      key={line.map((segment) => segment.text).join("")}
                    >
                      {line.map((segment) => (
                        <span
                          className={TONES[segment.tone ?? "plain"]}
                          key={segment.text}
                        >
                          {segment.text}
                        </span>
                      ))}
                    </span>
                  ))}
                </code>
              </pre>
            </div>
            <figcaption className="text-muted-foreground mt-3 text-sm">
              {t.sample.caption}
            </figcaption>
          </figure>
        </section>

        <section className="bg-card/40 border-y">
          <div className="mx-auto grid max-w-6xl gap-10 px-4 py-20 sm:px-6 md:grid-cols-[1fr_2fr]">
            <div>
              <h2 className="text-3xl font-semibold tracking-tight">
                {t.news.title}
              </h2>
              <p className="text-muted-foreground mt-4">{t.news.lead}</p>
            </div>
            <ol className="space-y-8">
              {t.news.items.map((item) => (
                <li
                  className="grid gap-2 sm:grid-cols-[5rem_1fr]"
                  key={item.href}
                >
                  <span className="text-primary font-mono text-sm">
                    {item.date}
                  </span>
                  <div>
                    <p className="text-pretty">{item.body}</p>
                    <a
                      className="text-muted-foreground hover:text-foreground mt-1 inline-flex items-center gap-1 text-sm"
                      href={item.href}
                    >
                      {item.source}
                      <ArrowUpRight aria-hidden className="size-3.5" />
                    </a>
                  </div>
                </li>
              ))}
            </ol>
          </div>
        </section>

        <section className="mx-auto max-w-6xl px-4 py-24 sm:px-6" id="how">
          <h2 className="text-3xl font-semibold tracking-tight">
            {t.how.title}
          </h2>
          <p className="text-muted-foreground mt-4 max-w-2xl">{t.how.lead}</p>
          <ol className="bg-border mt-12 grid gap-px overflow-hidden rounded-xl border md:grid-cols-5">
            {t.how.steps.map((step, index) => (
              <li className="bg-background p-6" key={step.title}>
                <span className="text-primary font-mono text-sm">
                  {String(index + 1).padStart(2, "0")}
                </span>
                <h3 className="mt-3 text-lg font-medium">{step.title}</h3>
                <p className="text-muted-foreground mt-2 text-sm leading-relaxed">
                  {step.body}
                </p>
              </li>
            ))}
          </ol>
        </section>

        <section className="mx-auto max-w-6xl px-4 pb-24 sm:px-6">
          <h2 className="text-3xl font-semibold tracking-tight">
            {t.scope.title}
          </h2>
          <dl className="mt-10 grid gap-8 md:grid-cols-3">
            <div>
              <dt className="font-medium">{t.scope.languages}</dt>
              <dd className="text-muted-foreground mt-2">
                {t.scope.languagesBody}{" "}
                <span className="mt-2 block text-sm">{t.scope.planned}</span>
              </dd>
            </div>
            <div>
              <dt className="font-medium">{t.scope.formats}</dt>
              <dd className="text-muted-foreground mt-2">
                {t.scope.formatsBody}
              </dd>
            </div>
            <div>
              <dt className="font-medium">{t.scope.interfaces}</dt>
              <dd className="text-muted-foreground mt-2">
                {t.scope.interfacesBody}
              </dd>
            </div>
          </dl>
        </section>

        <section className="bg-card/40 border-t" id="download">
          <div className="mx-auto max-w-6xl px-4 py-24 sm:px-6">
            <h2 className="text-3xl font-semibold tracking-tight">
              {t.download.title}
            </h2>
            <p className="text-muted-foreground mt-4">{t.download.lead}</p>
            <Downloads os={os} release={release} t={t.download} />
            {release.state === "ready" && (
              <p className="text-muted-foreground mt-6 flex flex-wrap gap-x-6 gap-y-2 text-sm">
                <span>{t.download.version(release.tag)}</span>
                {checksums && (
                  <a className="hover:text-foreground" href={checksums.url}>
                    {t.download.checksums}
                  </a>
                )}
                <a className="hover:text-foreground" href={`${REPO}/releases`}>
                  {t.download.allReleases}
                </a>
              </p>
            )}
          </div>
        </section>
      </main>

      <footer className="text-muted-foreground mx-auto flex max-w-6xl flex-col gap-2 px-4 py-10 text-sm sm:px-6">
        <p>{t.footer.thesis}</p>
        <p>{t.footer.team}</p>
      </footer>
    </div>
  );
};

interface DownloadsProps {
  os: Os | null;
  release: Release;
  t: (typeof content)["en"]["download"];
}

const Downloads = ({ os, release, t }: DownloadsProps) => {
  if (release.state === "loading") {
    return <p className="text-muted-foreground mt-10">{t.loading}</p>;
  }
  if (release.state === "none") {
    return (
      <div className="mt-10 max-w-2xl">
        <p>{t.none}</p>
        <pre className="bg-background mt-4 overflow-x-auto rounded-xl border p-5 font-mono text-sm">
          <code>{BUILD_FROM_SOURCE}</code>
        </pre>
      </div>
    );
  }
  return (
    <ul className="mt-10 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
      {TARGETS.map((target) => {
        const asset = assetFor(release, target.file);
        if (!asset) {
          return null;
        }
        const suggested = target.os === os;
        return (
          <li key={target.file}>
            <a
              className="bg-background hover:border-primary data-[suggested=true]:border-primary/60 flex h-full flex-col gap-1 rounded-xl border p-5 transition-colors"
              data-suggested={suggested}
              href={asset.url}
            >
              <span className="flex items-center justify-between font-medium">
                {target.label}
                <ArrowDownToLine aria-hidden className="text-primary size-4" />
              </span>
              <span className="text-muted-foreground font-mono text-xs">
                {target.file}
              </span>
            </a>
          </li>
        );
      })}
    </ul>
  );
};
