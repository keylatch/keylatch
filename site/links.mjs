// Every outbound link on the landing site comes from here, and
// scripts/check-origins.mjs allows only these origins in the built output.
// When the docs move to their own domain, change DOCS_BASE and the check
// follows.
export const REPO_URL = 'https://github.com/keylatch/keylatch';
export const DOCS_BASE = `${REPO_URL}/blob/main/docs`;

export const links = {
  repo: REPO_URL,
  releases: `${REPO_URL}/releases`,
  docsHome: `${DOCS_BASE}/index.md`,
  whichSetup: `${DOCS_BASE}/which-setup.md`,
  whenSafe: `${REPO_URL}#when-is-it-safe`,
  docker: `${DOCS_BASE}/docker.md`,
  cliQuickstart: `${DOCS_BASE}/quickstart.md`,
  desktopApp: `${DOCS_BASE}/desktop-app.md`,
  faq: `${DOCS_BASE}/faq.md`,
};

export const allowedOrigins = [...new Set([new URL(REPO_URL).origin, new URL(DOCS_BASE).origin])];
