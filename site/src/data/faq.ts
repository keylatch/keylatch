// FAQ answers, shared by the FAQ section, the /faq page and its structured
// data. Answers are plain text so the same string works in both places.
export interface FaqItem {
  q: string;
  a: string;
}

export const basics: FaqItem[] = [
  {
    q: 'Does keylatch store my secrets?',
    a: 'No. With 1Password or Bitwarden, the secret values stay in your vault and keylatch keeps vault references. It does keep the access credential it uses to reach your vault, and the docs list it.',
  },
  {
    q: 'What does the agent actually get?',
    a: 'A gateway URL and a short-lived session token. The gateway adds the real key to the outgoing request, so the key never enters the agent’s process.',
  },
  {
    q: 'Which vaults work?',
    a: '1Password and Bitwarden are supported today. keylatch backend list shows every other backend and its support tier.',
  },
  {
    q: 'Which agents does it work with?',
    a: 'Any command you start with keylatch run. Claude Code, Codex CLI, Cursor, Gemini CLI, OpenCode, GitHub Copilot CLI and Antigravity also get a guard hook from keylatch install-guard. Aider has no hook API, so you start it with keylatch launch.',
  },
  {
    q: 'Does keylatch send my keys anywhere?',
    a: 'Only to the provider each key belongs to. The gateway runs on your machine, on 127.0.0.1, and forwards each request to the provider host the template allows, with the key added.',
  },
  {
    q: 'Does keylatch collect telemetry?',
    a: 'No. No command, daemon or gateway reports usage, errors or install identifiers, and there is no setting that turns it on. The audit log stays on your machine.',
  },
  {
    q: 'Is it free?',
    a: 'Yes. keylatch is open source under the Apache 2.0 license.',
  },
];

export const security: FaqItem[] = [
  {
    q: 'Is keylatch a security boundary against my agent?',
    a: 'Not in in-user mode, which is how keylatch runs today. It keeps keys out of model context and makes direct access hard and visible, but an agent running as you can still read files you own. The broker daemon is the boundary: it holds keys under a separate OS user.',
  },
  {
    q: 'When does broker mode arrive?',
    a: 'In v0.11.0 on Linux with systemd, and in v0.12.0 on macOS and Windows. keylatch doctor tells you which mode you are running.',
  },
  {
    q: 'What happens when a token expires?',
    a: 'The gateway refuses requests made with it. The agent needs a new token from keylatch; it cannot extend the old one itself.',
  },
  {
    q: 'Can an agent approve its own request?',
    a: 'keylatch approve and keylatch deny refuse to run inside agent sessions. They need an interactive terminal, a presence check and the approver passphrase, and each decision is signed. An agent that can open its own pseudo-terminal can still get past the terminal check, which is why the broker exists.',
  },
  {
    q: 'What does the audit log record?',
    a: 'Every read, write, injection and gateway call, without the value. Entries are HMAC-chained, so keylatch audit --verify-chain finds any edit.',
  },
  {
    q: 'How do I verify a download?',
    a: 'Each release ships a checksums file signed with cosign through GitHub Actions, SLSA provenance and an SBOM. The verification guide walks through each check.',
  },
];

export const setup: FaqItem[] = [
  {
    q: 'Do I have to use the CLI or Docker?',
    a: 'No. Container + CLI, CLI only and the App all run the same gateway. Pick the one that fits how you work.',
  },
  {
    q: 'keylatch run says the gateway is not running. What now?',
    a: 'Start it with keylatch gateway up --detach and run the command again. keylatch gateway status shows its state. Connections that mint credentials, such as aws or github-app, work without the gateway through --runtime minted.',
  },
  {
    q: 'Does it work in CI?',
    a: 'Yes. With 1Password, set OP_SERVICE_ACCOUNT_TOKEN and use the op backend, so no interactive unlock is needed. With Bitwarden, set BW_SESSION from bw unlock --raw.',
  },
  {
    q: 'Can I connect several providers?',
    a: 'Yes. Each keylatch connect stores a separate connection, and keylatch run takes the connection name, so each command gets exactly the key you name. keylatch list shows them all.',
  },
  {
    q: 'How do I rotate a key?',
    a: 'Run keylatch connect again with the new value. It replaces the entry and keeps the old version, which keylatch versions lists and keylatch rollback restores.',
  },
  {
    q: 'How do I check my setup?',
    a: 'Run keylatch doctor. It checks the environment, the gateway, the backend and your connections, and says whether the agent guard is installed and current.',
  },
];

export const allFaqs = [...basics, ...security, ...setup];

export function faqPageJsonLd(items: FaqItem[]) {
  return {
    '@context': 'https://schema.org',
    '@type': 'FAQPage',
    mainEntity: items.map((f) => ({
      '@type': 'Question',
      name: f.q,
      acceptedAnswer: { '@type': 'Answer', text: f.a },
    })),
  };
}
