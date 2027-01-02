export type Lang = "en" | "pt";

export const REPO = "https://github.com/Edgarcsr/agentq";

interface Step {
  title: string;
  body: string;
}

interface NewsItem {
  date: string;
  body: string;
  source: string;
  href: string;
}

export interface Content {
  nav: { how: string; download: string; source: string };
  hero: {
    title: string;
    lead: string;
    download: string;
    downloadFor: (os: string) => string;
    source: string;
    platforms: string;
  };
  sample: { caption: string };
  news: { title: string; lead: string; items: NewsItem[] };
  how: { title: string; lead: string; steps: Step[] };
  scope: {
    title: string;
    languages: string;
    languagesBody: string;
    planned: string;
    formats: string;
    formatsBody: string;
    interfaces: string;
    interfacesBody: string;
  };
  download: {
    title: string;
    lead: string;
    loading: string;
    none: string;
    fromSource: string;
    checksums: string;
    allReleases: string;
    version: (tag: string) => string;
  };
  footer: { thesis: string; team: string };
}

const en: Content = {
  nav: { how: "How it works", download: "Download", source: "Source" },
  hero: {
    title: "Find the cryptography quantum computers will break",
    lead: "agentq reads your source code, finds RSA, elliptic curves and weak hashes even behind aliases and constants, works out what each key is for, and tells you which NIST post-quantum algorithm replaces it.",
    download: "Download",
    downloadFor: (os) => `Download for ${os}`,
    source: "View the source",
    platforms:
      "macOS, Windows and Linux. Command line, terminal interface and desktop app.",
  },
  sample: {
    caption:
      "A key pair that encrypts gets ML-KEM; one that signs would get ML-DSA.",
  },
  news: {
    title: "Why now",
    lead: "The migration to post-quantum cryptography is no longer a plan for later. In nine days of December 2026:",
    items: [
      {
        date: "Nov 30",
        body: "Anthropic published research, produced by Claude models, describing a theoretical quantum attack on the structured lattices behind ML-KEM and ML-DSA. It is far from practical at the sizes in use, and it shows why the advice has to stay up to date.",
        source: "The Hacker News",
        href: "https://thehackernews.com/2026/12/anthropics-ai-discovers-new-attack-on.html",
      },
      {
        date: "Dec 2",
        body: "NSA, CISA and ONCD asked operators to speed up the move to post-quantum encryption, and Amazon, Anthropic, Apple, Cloudflare, Google, Microsoft, OpenAI and Oracle backed it in a joint statement.",
        source: "CNBC",
        href: "https://www.cnbc.com/2026/12/03/tech-microsoft-anthropic-quantum-crypto-nsa-warning.html",
      },
      {
        date: "Dec 8",
        body: "The Steam Client Beta started using ML-KEM key exchange for its persistent connections.",
        source: "Valve",
        href: "https://store.steampowered.com/news/group/4397053/view/713419836693155109",
      },
    ],
  },
  how: {
    title: "How it works",
    lead: "Every step runs on your machine. The code is read, never executed.",
    steps: [
      {
        title: "Scan",
        body: "Walks the project, respects .gitignore and skips dependencies, build output and tests.",
      },
      {
        title: "Detect",
        body: "Parses each file into a syntax tree and follows imports, aliases, constants and string building, so createHash: h then h('md5') is found and a comment that says RSA is not.",
      },
      {
        title: "Infer purpose",
        body: "Follows the variable that holds each key to the calls that use it, to tell signing from encryption and key exchange, and says how sure it is.",
      },
      {
        title: "Assess",
        body: "Checks each use against a knowledge base of 34 algorithms: what breaks it (Shor, Grover or a classical weakness), how urgent it is, and which post-quantum algorithm fits its purpose.",
      },
      {
        title: "Report",
        body: "Most urgent first, as text, JSON, Markdown, SARIF for code scanning or a CycloneDX cryptographic bill of materials.",
      },
    ],
  },
  scope: {
    title: "What it covers today",
    languages: "Languages",
    languagesBody:
      "JavaScript, TypeScript (Node.js), Python and Java, plus npm manifests and TLS settings.",
    planned: "Files in about 200 other languages (Go, C/C++, C#, Rust...) are listed but not analyzed yet.",
    formats: "Reports",
    formatsBody:
      "Text, JSON, Markdown, SARIF 2.1.0 and CycloneDX 1.6 CBOM, in English or Brazilian Portuguese.",
    interfaces: "Interfaces",
    interfacesBody:
      "The agentq command for scripts and CI, a terminal interface, and a desktop app (experimental).",
  },
  download: {
    title: "Download",
    lead: "Each archive has the agentq command and the desktop app.",
    loading: "Looking for the latest release...",
    none: "There is no release yet. Until the first one, build it from source with Rust:",
    fromSource: "Build from source",
    checksums: "SHA-256 checksums",
    allReleases: "All releases",
    version: (tag) => `Latest release: ${tag}`,
  },
  footer: {
    thesis: "agentq is an undergraduate thesis (TCC) in Computer Engineering.",
    team: "Henrico Birochi, Edgar Camacho Seabra Ribeiro, Vítor Agostino Braghittoni and Nicholas Birochi.",
  },
};

const pt: Content = {
  nav: { how: "Como funciona", download: "Download", source: "Código" },
  hero: {
    title: "Encontre a criptografia que computadores quânticos vão quebrar",
    lead: "O agentq lê o seu código-fonte, encontra RSA, curvas elípticas e hashes fracos mesmo atrás de apelidos e constantes, descobre para que serve cada chave e diz qual algoritmo pós-quântico do NIST a substitui.",
    download: "Baixar",
    downloadFor: (os) => `Baixar para ${os}`,
    source: "Ver o código",
    platforms:
      "macOS, Windows e Linux. Linha de comando, interface de terminal e app desktop.",
  },
  sample: {
    caption:
      "Um par de chaves que cifra recebe ML-KEM; um que assina receberia ML-DSA.",
  },
  news: {
    title: "Por que agora",
    lead: "A migração para a criptografia pós-quântica deixou de ser plano para depois. Em nove dias de dezembro de 2026:",
    items: [
      {
        date: "30 nov",
        body: "A Anthropic publicou pesquisas, produzidas por modelos Claude, que descrevem um ataque quântico teórico aos reticulados estruturados do ML-KEM e do ML-DSA. Ele está longe de ser prático nos tamanhos em uso, e mostra por que a recomendação precisa estar sempre atualizada.",
        source: "The Hacker News",
        href: "https://thehackernews.com/2026/12/anthropics-ai-discovers-new-attack-on.html",
      },
      {
        date: "2 dez",
        body: "NSA, CISA e ONCD pediram que a migração para a criptografia pós-quântica seja acelerada, e Amazon, Anthropic, Apple, Cloudflare, Google, Microsoft, OpenAI e Oracle apoiaram o pedido numa declaração conjunta.",
        source: "CNBC",
        href: "https://www.cnbc.com/2026/12/03/tech-microsoft-anthropic-quantum-crypto-nsa-warning.html",
      },
      {
        date: "8 dez",
        body: "O Steam Client Beta passou a usar troca de chaves ML-KEM nas conexões persistentes.",
        source: "Valve",
        href: "https://store.steampowered.com/news/group/4397053/view/713419836693155109",
      },
    ],
  },
  how: {
    title: "Como funciona",
    lead: "Tudo roda na sua máquina. O código é lido, nunca executado.",
    steps: [
      {
        title: "Varredura",
        body: "Percorre o projeto, respeita o .gitignore e ignora dependências, artefatos de build e testes.",
      },
      {
        title: "Detecção",
        body: "Transforma cada arquivo numa árvore sintática e segue importações, apelidos, constantes e concatenação: createHash: h seguido de h('md5') é encontrado, e um comentário que fala em RSA, não.",
      },
      {
        title: "Propósito",
        body: "Segue a variável que guarda cada chave até as chamadas que a usam, para separar assinatura de cifragem e troca de chaves, e diz quão certo está.",
      },
      {
        title: "Avaliação",
        body: "Confronta cada uso com uma base de 34 algoritmos: o que o quebra (Shor, Grover ou fraqueza clássica), a urgência e o algoritmo pós-quântico adequado ao propósito.",
      },
      {
        title: "Relatório",
        body: "O mais urgente primeiro, em texto, JSON, Markdown, SARIF para code scanning ou um inventário criptográfico CycloneDX.",
      },
    ],
  },
  scope: {
    title: "O que cobre hoje",
    languages: "Linguagens",
    languagesBody:
      "JavaScript, TypeScript (Node.js), Python e Java, além de manifestos do npm e configuração de TLS.",
    planned: "Arquivos em cerca de 200 outras linguagens (Go, C/C++, C#, Rust...) são listados, mas ainda não analisados.",
    formats: "Relatórios",
    formatsBody:
      "Texto, JSON, Markdown, SARIF 2.1.0 e CBOM CycloneDX 1.6, em inglês ou português.",
    interfaces: "Interfaces",
    interfacesBody:
      "O comando agentq para scripts e CI, uma interface de terminal e um app desktop (experimental).",
  },
  download: {
    title: "Download",
    lead: "Cada arquivo traz o comando agentq e o app desktop.",
    loading: "Procurando a versão mais recente...",
    none: "Ainda não há uma versão publicada. Até a primeira, compile a partir do código com Rust:",
    fromSource: "Compilar do código",
    checksums: "Somas SHA-256",
    allReleases: "Todas as versões",
    version: (tag) => `Versão mais recente: ${tag}`,
  },
  footer: {
    thesis:
      "O agentq é um Trabalho de Conclusão de Curso de Engenharia da Computação.",
    team: "Henrico Birochi, Edgar Camacho Seabra Ribeiro, Vítor Agostino Braghittoni e Nicholas Birochi.",
  },
};

export const content: Record<Lang, Content> = { en, pt };
