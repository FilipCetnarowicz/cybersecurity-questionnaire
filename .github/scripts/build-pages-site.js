#!/usr/bin/env node
/**
 * Buduje paczkę statyczną dla GitHub Pages poza katalogiem roboczym Git,
 * aby katalog główny repozytorium zachował czystą strukturę
 * (tylko prompt.md, questionnaire-<tool>.html, <tool>-config/ oraz .github/),
 * a jednocześnie adres główny https://<owner>.github.io/<repo>/ działał bez błędu 404:
 *   - przy 1 kwestionariuszu: natychmiast przekierowuje do niego (z kartą awaryjną),
 *   - przy >=2 kwestionariuszach: renderuje katalog wyboru wszystkich narzędzi.
 */

'use strict';

const fs = require('node:fs');
const path = require('node:path');

const REPO_ROOT = path.resolve(__dirname, '..', '..');

function parseArgs(argv) {
  let outDir = '/tmp/pages-site';
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--out-dir' && argv[i + 1]) {
      outDir = path.resolve(argv[i + 1]);
      i += 1;
    }
  }
  return { outDir };
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function extractMeta(htmlContent, fileName) {
  const titleMatch = htmlContent.match(/<title>([^<]+)<\/title>/i);
  const descMatch = htmlContent.match(/<meta\s+name=["']description["']\s+content=["']([^"']+)["']/i);
  const toolMatch = fileName.match(/^questionnaire-([a-z0-9_-]+)\.html$/i);
  const toolSlug = toolMatch ? toolMatch[1] : fileName.replace(/\.html$/i, '');
  return {
    fileName,
    toolSlug,
    title: titleMatch ? titleMatch[1].trim() : fileName,
    description: descMatch
      ? descMatch[1].trim()
      : `Interaktywny kwestionariusz wdrożeniowy IaC dla narzędzia ${toolSlug}.`,
  };
}

function buildIndexHtml(items) {
  const single = items.length === 1 ? items[0] : null;
  const redirectHead = single
    ? `  <meta http-equiv="refresh" content="0; url=./${escapeHtml(single.fileName)}">\n` +
      `  <script>window.location.replace("./" + ${JSON.stringify(single.fileName)} + window.location.search + window.location.hash);</script>`
    : '';

  const cardsHtml = items
    .map(
      (item) => `
      <a class="card" href="./${escapeHtml(item.fileName)}">
        <span class="badge">${escapeHtml(item.toolSlug.toUpperCase())} &bull; IaC</span>
        <h2>${escapeHtml(item.title)}</h2>
        <p>${escapeHtml(item.description)}</p>
        <span class="cta">Otwórz kwestionariusz &rarr;</span>
      </a>`
    )
    .join('\n');

  return `<!DOCTYPE html>
<html lang="pl">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Kwestionariusze Wdrożeniowe IaC — Cybersecurity Studio</title>
  <link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='6' fill='%230d5c4d'/%3E%3Cpath d='M16 6l9 4v6c0 5.55-3.84 10.74-9 12-5.16-1.26-9-6.45-9-12v-6l9-4z' fill='%23e1f0ec'/%3E%3C/svg%3E">
${redirectHead}
  <style>
    :root {
      --bg: #f6f8f7;
      --surface: #ffffff;
      --border: #d5dedb;
      --text: #101816;
      --muted: #4b5d58;
      --accent: #0d5c4d;
      --accent-soft: #e3f1ee;
    }
    @media (prefers-color-scheme: dark) {
      :root {
        --bg: #0c1110;
        --surface: #131b19;
        --border: #24332f;
        --text: #e7efed;
        --muted: #98aba5;
        --accent: #36b399;
        --accent-soft: #162c27;
      }
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      padding: 3rem 1.5rem;
    }
    .wrap { max-width: 880px; margin: 0 auto; }
    header { margin-bottom: 2rem; }
    h1 { font-size: 1.65rem; margin: 0 0 0.5rem; letter-spacing: -0.02em; }
    .lead { color: var(--muted); margin: 0; line-height: 1.5; }
    .grid { display: grid; gap: 1rem; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); }
    .card {
      display: block;
      text-decoration: none;
      color: inherit;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 1.35rem 1.5rem;
      transition: border-color 140ms ease, transform 140ms ease;
    }
    .card:hover { border-color: var(--accent); transform: translateY(-1px); }
    .badge {
      display: inline-block;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 0.75rem;
      font-weight: 600;
      padding: 0.2rem 0.55rem;
      border-radius: 4px;
      background: var(--accent-soft);
      color: var(--accent);
      margin-bottom: 0.75rem;
    }
    .card h2 { font-size: 1.1rem; margin: 0 0 0.5rem; line-height: 1.35; }
    .card p { font-size: 0.9rem; color: var(--muted); margin: 0 0 1rem; line-height: 1.5; }
    .cta { font-size: 0.88rem; font-weight: 600; color: var(--accent); }
  </style>
</head>
<body>
  <main class="wrap">
    <header>
      <h1>Kwestionariusze Wdrożeniowe Infrastructure as Code</h1>
      <p class="lead">${
        single
          ? 'Trwa przekierowanie do aktywnego kwestionariusza wdrożeniowego...'
          : 'Wybierz docelowe oprogramowanie, aby skonfigurować i wygenerować paczkę IaC poprzez IssueOps:'
      }</p>
    </header>
    <section class="grid">
${cardsHtml}
    </section>
  </main>
</body>
</html>
`;
}

function main() {
  const { outDir } = parseArgs(process.argv.slice(2));
  fs.rmSync(outDir, { recursive: true, force: true });
  fs.mkdirSync(outDir, { recursive: true });

  const rootEntries = fs.readdirSync(REPO_ROOT, { withFileTypes: true });
  const questionnaires = rootEntries
    .filter((entry) => entry.isFile() && /^questionnaire-[a-z0-9_-]+\.html$/i.test(entry.name))
    .map((entry) => entry.name)
    .sort();

  if (questionnaires.length === 0) {
    throw new Error('Nie znaleziono żadnego pliku questionnaire-<tool>.html w katalogu głównym.');
  }

  const items = [];
  for (const fileName of questionnaires) {
    const srcHtml = path.join(REPO_ROOT, fileName);
    const dstHtml = path.join(outDir, fileName);
    const htmlContent = fs.readFileSync(srcHtml, 'utf8');
    fs.writeFileSync(dstHtml, htmlContent, 'utf8');

    const meta = extractMeta(htmlContent, fileName);
    items.push(meta);

    const profileRel = path.join(`${meta.toolSlug}-config`, 'answers-profile.json');
    const srcProfile = path.join(REPO_ROOT, profileRel);
    if (fs.existsSync(srcProfile)) {
      const dstProfile = path.join(outDir, profileRel);
      fs.mkdirSync(path.dirname(dstProfile), { recursive: true });
      fs.copyFileSync(srcProfile, dstProfile);
    }
  }

  fs.writeFileSync(path.join(outDir, '.nojekyll'), '', 'utf8');
  fs.writeFileSync(path.join(outDir, 'index.html'), buildIndexHtml(items), 'utf8');
  console.log(`[OK] Zbudowano paczkę GitHub Pages w ${outDir} (kwestionariusze: ${items.length}).`);
}

main();
