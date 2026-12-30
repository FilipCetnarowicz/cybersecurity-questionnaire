#!/usr/bin/env node
'use strict';

/**
 * Kompilator samowystarczalnego pliku questionnaire-<tool>.html w katalogu głównym repozytorium.
 * Składa wspólny szablon UI (.github/shared/ui-template/) z definicją pytań i walidatorami
 * danego narzędzia (.github/generators/<tool>/), eliminując jakąkolwiek duplikację kodu
 * i zapewniając 100% działanie zarówno na GitHub Pages, jak i lokalnie z dysku (file://).
 *
 * Użycie:
 *   node .github/scripts/build-html.js --tool wazuh
 *   node .github/scripts/build-html.js --tool wazuh --check
 */

const fs = require('node:fs');
const path = require('node:path');

const TOOL_METADATA = {
  wazuh: {
    tool: 'wazuh',
    repo: 'FilipCetnarowicz/cybersecurity-questionnaire',
    title: 'Kwestionariusz Wdrożeniowy IaC — Wazuh 5.0 Standalone (Ubuntu 26.04 LTS)',
    subtitle: 'Wazuh 5.0.0 All-in-One • Ubuntu 26.04 LTS • Natywny APT & Bash IaC • Beztokenowy GitHub IssueOps -> Pull Request',
    metaDescription: 'Interaktywny kwestionariusz architektoniczny i generator konfiguracji Infrastructure as Code (secure-by-default) dla serwera Wazuh 5.0 na Ubuntu 26.04 LTS pod testy penetracyjne.'
  }
};

function sanitizeInlineScript(code) {
  return code
    .replace(/^'use strict';\s*/m, '')
    .replace(/<\/script>/gi, '<\\/script>');
}

function buildHtmlForTool(repoRoot, toolSlug) {
  const meta = TOOL_METADATA[toolSlug] || {
    tool: toolSlug,
    repo: 'FilipCetnarowicz/cybersecurity-questionnaire',
    title: `Kwestionariusz Wdrożeniowy IaC — ${toolSlug.toUpperCase()}`,
    subtitle: `${toolSlug.toUpperCase()} • Infrastructure as Code • GitHub IssueOps`,
    metaDescription: `Interaktywny kwestionariusz wdrożeniowy IaC dla ${toolSlug}.`
  };

  const css = fs.readFileSync(path.join(repoRoot, '.github', 'shared', 'ui-template', 'styles.css'), 'utf8');
  const wizardJs = fs.readFileSync(path.join(repoRoot, '.github', 'shared', 'ui-template', 'wizard-app.js'), 'utf8');
  const questionsJs = fs.readFileSync(path.join(repoRoot, '.github', 'generators', toolSlug, 'questions.js'), 'utf8');
  const moreInfoPath = path.join(repoRoot, '.github', 'generators', toolSlug, 'more-info.js');
  const moreInfoJs = fs.existsSync(moreInfoPath)
    ? fs.readFileSync(moreInfoPath, 'utf8')
    : 'const QUESTION_MORE_INFO = {};';
  const validatorsJs = fs.readFileSync(path.join(repoRoot, '.github', 'generators', toolSlug, 'validators.js'), 'utf8');

  return `<!DOCTYPE html>
<html lang="pl" data-theme="light">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>${meta.title}</title>
  <meta name="description" content="${meta.metaDescription}">
  <link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='6' fill='%230d5c4d'/%3E%3Cpath d='M16 6l9 4v6c0 5.55-3.84 10.74-9 12-5.16-1.26-9-6.45-9-12v-6l9-4z' fill='%23e1f0ec'/%3E%3C/svg%3E">
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;600;700&display=swap" rel="stylesheet">
  <style>
${css}
  </style>
</head>
<body>
  <header class="topbar">
    <div class="topbar-brand">
      <h1>${meta.title}</h1>
      <span class="topbar-subtitle">${meta.subtitle}</span>
    </div>
    <div class="topbar-actions">
      <input type="file" id="file-import-input" accept="application/json,.json" class="hidden">
      <button type="button" class="btn" id="btn-load-repo-profile" title="Pobiera aktualny plik ${meta.tool}-config/answers-profile.json z repozytorium GitHub Pages">Wczytaj profil z repo</button>
      <button type="button" class="btn" id="btn-import-json" title="Wczytaj plik JSON z dysku">Import JSON</button>
      <button type="button" class="btn" id="btn-export-json" title="Zapisz bieżące odpowiedzi do pliku JSON">Eksport JSON</button>
      <button type="button" class="btn" id="btn-reset-all" title="Przywróć wszystkie odpowiedzi do rekomendacji secure-by-default">Reset domyślnych</button>
      <button type="button" class="btn" id="btn-theme-toggle" title="Przełącz motyw jasny / ciemny">Motyw</button>
      <button type="button" class="btn btn-primary" id="btn-generate-issueops">Generuj ${meta.tool}-config (Pull Request)</button>
    </div>
  </header>

  <div class="workspace">
    <aside class="sidebar" aria-label="Podsumowanie wymiarowania i nawigacja po sekcjach">
      <div class="capacity-box">
        <div class="capacity-title">Wymiarowanie na żywo (Wazuh 5.0)</div>
        <div class="capacity-grid">
          <div class="metric-item">
            <span class="metric-label">Widoczne pytania</span>
            <span class="metric-value" id="metric-questions">—</span>
          </div>
          <div class="metric-item">
            <span class="metric-label">Zmodyfikowano</span>
            <span class="metric-value" id="metric-modified">0</span>
          </div>
          <div class="metric-item">
            <span class="metric-label">JVM Heap / RAM</span>
            <span class="metric-value" id="metric-jvm">—</span>
          </div>
          <div class="metric-item">
            <span class="metric-label">Szac. dysk / Limit</span>
            <span class="metric-value" id="metric-disk">—</span>
          </div>
          <div class="metric-item" style="grid-column: span 2;">
            <span class="metric-label">Łącznie agentów (aktywne grupy)</span>
            <span class="metric-value" id="metric-agents">—</span>
          </div>
        </div>
      </div>

      <nav aria-label="Sekcje kwestionariusza według priorytetu">
        <ul class="nav-list" id="section-nav-list"></ul>
      </nav>
    </aside>

    <main class="main-sheet">
      <div class="filter-bar" role="search">
        <input type="search" id="search-filter-input" class="search-input" placeholder="Szukaj po kodzie (np. Q021), parametrze (remoted, Sysmon, MLKEM, 1517, ISM) lub prostym opisie...">
        <select id="priority-filter-select" class="filter-select" aria-label="Filtruj według priorytetu">
          <option value="all">Wszystkie priorytety (P1–P5)</option>
          <option value="1">Tylko P1 — Krytyczne</option>
          <option value="2">Tylko P2 — Bardzo wysokie</option>
          <option value="3">Tylko P3 — Wysokie</option>
          <option value="4">Tylko P4 — Średnie</option>
          <option value="5">Tylko P5 — Operacyjne</option>
        </select>
        <label class="checkbox-inline" for="modified-only-checkbox" title="Pokaż wyłącznie pytania zmienione względem domyślnego profilu secure-by-default">
          <input type="checkbox" id="modified-only-checkbox">
          <span>Tylko zmienione</span>
        </label>
        <button type="button" class="btn btn-more-all" id="btn-toggle-all-more" aria-pressed="false" title="Rozwiń lub zwiń wszystkie proste opisy MORE w kwestionariuszu">Rozwiń wszystkie MORE</button>
      </div>

      <div class="validation-panel is-ok" id="validation-panel" role="status" aria-live="polite"></div>

      <div id="sections-container" class="main-sheet"></div>
    </main>
  </div>

  <div class="modal-backdrop" id="issueops-modal" role="dialog" aria-modal="true" aria-labelledby="issueops-modal-title">
    <div class="modal-dialog">
      <h3 id="issueops-modal-title">Wyzwolenie generatora chmurowego GitHub Actions (IssueOps)</h3>
      <p style="margin: 0; font-size: 0.85rem; color: var(--text-secondary);">
        Po kliknięciu poniższego przycisku otworzy się gotowe zgłoszenie GitHub Issue ze skompresowanym ładunkiem Twoich odpowiedzi (zero tokenów PAT). Workflow GitHub Actions zweryfikuje tożsamość właściciela repozytorium (<code>github.actor == github.repository_owner</code>), zwaliduje pliki XML/YAML/JSON/Bash, otworzy <strong>Pull Request</strong> ze zaktualizowanym folderem <code>${meta.tool}-config/</code> i automatycznie zamknie zgłoszenie.
      </p>
      <div style="font-family: var(--font-mono); font-size: 0.77rem; color: var(--accent-text);" id="issueops-url-status"></div>
      <textarea id="issueops-payload-preview" class="payload-preview" readonly aria-label="Podgląd ładunku IssueOps"></textarea>
      <div class="modal-footer">
        <button type="button" class="btn" id="btn-close-modal">Zamknij</button>
        <button type="button" class="btn" id="btn-copy-payload">Kopiuj ładunek</button>
        <a href="#" target="_blank" rel="noopener noreferrer" class="btn btn-primary" id="btn-open-github-issue">Otwórz GitHub Issue i wygeneruj PR</a>
      </div>
    </div>
  </div>

  <div class="toast" id="app-toast" role="status" aria-live="polite"></div>

  <script>
'use strict';
window.QUESTIONNAIRE_META = ${JSON.stringify(meta, null, 2)};

${sanitizeInlineScript(questionsJs)}

${sanitizeInlineScript(moreInfoJs)}

${sanitizeInlineScript(validatorsJs)}

${sanitizeInlineScript(wizardJs)}
  </script>
</body>
</html>
`;
}

function main() {
  const args = process.argv.slice(2);
  let toolSlug = 'wazuh';
  let checkOnly = false;

  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--tool' && args[i + 1]) {
      toolSlug = args[++i];
    } else if (args[i] === '--check') {
      checkOnly = true;
    }
  }

  const repoRoot = path.resolve(__dirname, '../..');
  const outPath = path.join(repoRoot, `questionnaire-${toolSlug}.html`);
  const expectedHtml = buildHtmlForTool(repoRoot, toolSlug);

  if (checkOnly) {
    if (!fs.existsSync(outPath)) {
      console.error(`[BŁĄD] Brak pliku ${outPath}`);
      process.exit(1);
    }
    const currentHtml = fs.readFileSync(outPath, 'utf8');
    if (currentHtml !== expectedHtml) {
      console.error(`[BŁĄD] Plik questionnaire-${toolSlug}.html jest niezsynchronizowany ze źródłami w .github/! Uruchom: node .github/scripts/build-html.js --tool ${toolSlug}`);
      process.exit(1);
    }
    console.log(`[OK] Plik questionnaire-${toolSlug}.html jest w pełni zsynchronizowany ze źródłami.`);
    return;
  }

  fs.writeFileSync(outPath, expectedHtml, 'utf8');
  console.log(`[OK] Zbudowano samowystarczalny plik ${outPath} (${Buffer.byteLength(expectedHtml, 'utf8')} bajtów).`);
}

main();
