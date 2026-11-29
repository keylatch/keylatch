// Fails when the built site references an origin other than the docs and the
// repository. The landing page loads no third-party scripts, fonts, players or
// analytics, and this keeps it that way.
//
// usage: node scripts/check-origins.mjs [dist-dir]
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { extname, join, relative } from 'node:path';
import { allowedOrigins } from '../links.mjs';

const root = process.argv[2] ?? 'dist';
const TEXT = new Set(['.html', '.css', '.js', '.mjs', '.json', '.svg', '.xml', '.txt', '.webmanifest']);

// Absolute and protocol-relative URLs. XML namespace declarations and the
// JSON-LD vocabulary are identifiers, not requests, so they are skipped.
const URL_RE = /(?:https?:)?\/\/[a-z0-9.-]+\.[a-z]{2,}(?::\d+)?/gi;
const XMLNS_RE = /\bxmlns(?::\w+)?\s*=\s*(["'])[^"']*\1/g;
const JSONLD_CONTEXT_RE = /"@context"\s*:\s*"https:\/\/schema\.org"/g;

function* walk(dir) {
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) yield* walk(path);
    else yield path;
  }
}

const allowed = new Set(allowedOrigins.map((o) => o.toLowerCase()));
const problems = [];
let scanned = 0;

for (const file of walk(root)) {
  if (!TEXT.has(extname(file).toLowerCase())) continue;
  scanned += 1;
  const text = readFileSync(file, 'utf8').replace(XMLNS_RE, '').replace(JSONLD_CONTEXT_RE, '');
  for (const match of text.matchAll(URL_RE)) {
    const raw = match[0];
    const origin = (raw.startsWith('//') ? `https:${raw}` : raw).toLowerCase();
    if (!allowed.has(origin)) problems.push(`${relative(root, file)}: ${raw}`);
  }
}

if (scanned === 0) {
  console.error(`check-origins: no files scanned under ${root}; run the build first`);
  process.exit(1);
}
if (problems.length > 0) {
  console.error('check-origins: external origins outside the allowlist:');
  for (const p of problems) console.error(`  ${p}`);
  console.error(`allowed: ${[...allowed].join(', ')}`);
  process.exit(1);
}
console.log(`check-origins: ${scanned} files, only ${[...allowed].join(', ')}`);
