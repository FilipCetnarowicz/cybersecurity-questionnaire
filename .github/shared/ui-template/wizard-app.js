'use strict';

/**
 * Uniwersalny silnik przeglądarkowy kreatora IaC (Vanilla JS).
 * Funkcje:
 *  - Dynamiczne gałęzie warunkowe (showIf) i wartości domyślne secure-by-default
 *  - Walidacja konfliktów i wymiarowania zasobów na żywo (RAM -> JVM Heap, dysk, porty)
 *  - Autozapis roboczy w localStorage + wczytywanie answers-profile.json z repozytorium 1 kliknięciem
 *  - Beztokenowy IssueOps: kompresja odpowiedzi w przeglądarce (CompressionStream('deflate-raw') + base64url)
 *    z automatycznym fallbackiem do schowka przy przekroczeniu limitu ~7 KB URL GitHuba.
 */

(function initQuestionnaireApp() {
  const APP_CONFIG = window.QUESTIONNAIRE_META;
  const STORAGE_KEY = `cybersec_questionnaire_draft_${APP_CONFIG.tool}_v1`;
  const THEME_KEY = 'cybersec_questionnaire_theme';
  const MAX_SAFE_ISSUE_URL_LEN = 7000;

  const defaults = getDefaultAnswers();
  let state = loadInitialState();
  let filterState = {
    query: '',
    priority: 'all',
    onlyModified: false
  };

  function loadInitialState() {
    try {
      const savedTheme = localStorage.getItem(THEME_KEY);
      if (savedTheme === 'dark' || savedTheme === 'light') {
        document.documentElement.setAttribute('data-theme', savedTheme);
      }
      const raw = localStorage.getItem(STORAGE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (parsed && typeof parsed === 'object') {
          return mergeWithDefaults(parsed);
        }
      }
    } catch (_err) {
      // Ignoruj błędy dostępu do localStorage w trybie ścisłej prywatności
    }
    return mergeWithDefaults({});
  }

  function mergeWithDefaults(partial) {
    const next = {};
    for (const q of QUESTIONS) {
      if (partial && Object.prototype.hasOwnProperty.call(partial, q.id)) {
        next[q.id] = partial[q.id];
      } else {
        next[q.id] = Array.isArray(q.default) ? [...q.default] : q.default;
      }
    }
    return next;
  }

  function persistDraft() {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
    } catch (_err) {
      // Ignoruj przekroczenie kwoty
    }
  }

  function showToast(msg) {
    const el = document.getElementById('app-toast');
    if (!el) return;
    el.textContent = msg;
    el.classList.add('is-visible');
    clearTimeout(showToast._timer);
    showToast._timer = setTimeout(() => el.classList.remove('is-visible'), 3200);
  }

  function isModified(q) {
    return JSON.stringify(state[q.id]) !== JSON.stringify(defaults[q.id]);
  }

  function escapeHtml(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function renderControlHtml(q) {
    const val = state[q.id];
    const inputId = `input-${q.id}`;

    if (q.type === 'boolean') {
      return `
        <div class="bool-segmented" role="group" aria-labelledby="label-${q.id}">
          <button type="button" id="${inputId}-yes" class="bool-btn ${val === true ? 'is-selected' : ''}" data-q-bool="${q.id}" data-bool-val="true">Tak (Włączone)</button>
          <button type="button" id="${inputId}-no" class="bool-btn ${val === false ? 'is-selected' : ''}" data-q-bool="${q.id}" data-bool-val="false">Nie (Wyłączone)</button>
        </div>
      `;
    }

    if (q.type === 'select') {
      const opts = (q.options || [])
        .map((o) => `<option value="${escapeHtml(o.value)}" ${String(val) === String(o.value) ? 'selected' : ''}>${escapeHtml(o.label)}</option>`)
        .join('');
      return `<select id="${inputId}" class="control-select" data-q-input="${q.id}">${opts}</select>`;
    }

    if (q.type === 'number') {
      const inputEl = `<input type="number" id="${inputId}" class="control-input" data-q-input="${q.id}" value="${escapeHtml(val)}" ${q.min !== undefined ? `min="${q.min}"` : ''} ${q.max !== undefined ? `max="${q.max}"` : ''}>`;
      if (q.unit) {
        return `<div class="number-unit-group">${inputEl}<span class="unit-addon">${escapeHtml(q.unit)}</span></div>`;
      }
      return inputEl;
    }

    if (q.type === 'multiselect') {
      const arr = Array.isArray(val) ? val : [];
      const items = (q.options || [])
        .map((o, idx) => {
          const checked = arr.includes(o.value) ? 'checked' : '';
          return `
            <label class="multiselect-option" for="${inputId}-${idx}">
              <input type="checkbox" id="${inputId}-${idx}" data-q-multi="${q.id}" value="${escapeHtml(o.value)}" ${checked}>
              <span>${escapeHtml(o.label)}</span>
            </label>
          `;
        })
        .join('');
      return `<div class="multiselect-list" id="${inputId}">${items}</div>`;
    }

    return `<input type="text" id="${inputId}" class="control-input" data-q-input="${q.id}" value="${escapeHtml(val)}" placeholder="${escapeHtml(q.placeholder || '')}">`;
  }

  function getMoreInfo(q) {
    if (q.moreInfo) return q.moreInfo;
    if (typeof QUESTION_MORE_INFO !== 'undefined' && QUESTION_MORE_INFO && QUESTION_MORE_INFO[q.id]) {
      return QUESTION_MORE_INFO[q.id];
    }
    return null;
  }

  function getMoreSearchText(info) {
    if (!info) return '';
    if (typeof info === 'string') return info;
    return `${info.what || ''} ${info.why || ''} ${info.tip || ''}`;
  }

  function renderMoreHtml(q) {
    const info = getMoreInfo(q);
    if (!info) return { btnHtml: '', boxHtml: '' };

    const btnHtml = ` <button type="button" class="btn-more" id="more-btn-${q.id}" data-q-more="${q.id}" aria-expanded="false" aria-controls="more-box-${q.id}" title="Pokaż prostsze i szersze wyjaśnienie">MORE <span class="btn-more-chevron" aria-hidden="true">▾</span></button>`;

    let innerHtml = '';
    if (typeof info === 'string') {
      innerHtml = `<p class="q-more-item">${escapeHtml(info)}</p>`;
    } else {
      if (info.what) {
        innerHtml += `<p class="q-more-item"><span class="q-more-tag">O co chodzi:</span> ${escapeHtml(info.what)}</p>`;
      }
      if (info.why) {
        innerHtml += `<p class="q-more-item"><span class="q-more-tag">Dlaczego to ważne:</span> ${escapeHtml(info.why)}</p>`;
      }
      if (info.tip) {
        innerHtml += `<p class="q-more-item"><span class="q-more-tag q-more-tag-tip">Jak zdecydować:</span> ${escapeHtml(info.tip)}</p>`;
      }
    }

    const boxHtml = `
      <div class="q-more-box hidden" id="more-box-${q.id}" role="region" aria-labelledby="more-btn-${q.id}">
        ${innerHtml}
      </div>
    `;
    return { btnHtml, boxHtml };
  }

  function setMoreExpanded(qid, expanded) {
    const btn = document.getElementById(`more-btn-${qid}`);
    const box = document.getElementById(`more-box-${qid}`);
    if (!btn || !box) return;
    btn.classList.toggle('is-open', expanded);
    btn.setAttribute('aria-expanded', expanded ? 'true' : 'false');
    box.classList.toggle('hidden', !expanded);
  }

  function syncToggleAllMoreButton() {
    const toggleBtn = document.getElementById('btn-toggle-all-more');
    if (!toggleBtn) return;
    const allMoreBtns = Array.from(document.querySelectorAll('.btn-more'));
    const allOpen = allMoreBtns.length > 0 && allMoreBtns.every((b) => b.classList.contains('is-open'));
    toggleBtn.setAttribute('aria-pressed', allOpen ? 'true' : 'false');
    toggleBtn.textContent = allOpen ? 'Zwiń wszystkie MORE' : 'Rozwiń wszystkie MORE';
  }

  function buildInitialDom() {
    const sectionsContainer = document.getElementById('sections-container');
    const navList = document.getElementById('section-nav-list');
    let navHtml = '';
    let sectionsHtml = '';

    for (const sec of SECTIONS) {
      const secQuestions = QUESTIONS.filter((q) => q.section === sec.id);
      navHtml += `
        <li>
          <a class="nav-link" href="#section-${sec.id}" id="nav-${sec.id}">
            <span>${String(sec.order).padStart(2, '0')}. ${escapeHtml(sec.title.split('(')[0].trim())}</span>
            <span class="nav-count" id="nav-count-${sec.id}">${secQuestions.length}</span>
          </a>
        </li>
      `;

      const rowsHtml = secQuestions
        .map((q) => {
          const useSpanLabel = q.type === 'boolean' || q.type === 'multiselect';
          const labelHtml = useSpanLabel
            ? `<span class="q-label" id="label-${q.id}">${escapeHtml(q.label)}</span>`
            : `<label class="q-label" id="label-${q.id}" for="input-${q.id}">${escapeHtml(q.label)}</label>`;
          const { btnHtml, boxHtml } = renderMoreHtml(q);
          return `
          <div class="question-row" id="q-row-${q.id}" data-qid="${q.id}">
            <div class="q-info">
              <div class="q-meta">
                <span class="q-code">${q.code}</span>
                <span class="badge-prio prio-${q.priority}">P${q.priority}</span>
                <span class="badge-target">${escapeHtml(q.target)}</span>
                <span class="badge-modified hidden" id="mod-badge-${q.id}">Zmieniono</span>
              </div>
              ${labelHtml}
              <p class="q-hint">${escapeHtml(q.hint)}${btnHtml}</p>
              ${boxHtml}
            </div>
            <div class="q-control-wrap">
              <div id="ctrl-mount-${q.id}">
                ${renderControlHtml(q)}
              </div>
              <button type="button" class="reset-micro hidden" id="reset-btn-${q.id}" data-q-reset="${q.id}">Przywróć secure-by-default</button>
            </div>
          </div>
        `;
        })
        .join('');

      sectionsHtml += `
        <section class="section-block" id="section-${sec.id}" data-sec-id="${sec.id}">
          <div class="section-header">
            <div class="section-header-top">
              <h2>${String(sec.order).padStart(2, '0')}. ${escapeHtml(sec.title)}</h2>
              <span class="badge-prio prio-${sec.priority}">${escapeHtml(sec.priorityLabel)}</span>
            </div>
            <p class="section-desc">${escapeHtml(sec.description)}</p>
          </div>
          <div class="section-rows">
            ${rowsHtml}
          </div>
        </section>
      `;
    }

    navList.innerHTML = navHtml;
    sectionsContainer.innerHTML = sectionsHtml;
  }

  function syncRowInputsFromState() {
    for (const q of QUESTIONS) {
      const mount = document.getElementById(`ctrl-mount-${q.id}`);
      if (mount) {
        mount.innerHTML = renderControlHtml(q);
      }
    }
  }

  function refreshVisibilityAndMetrics() {
    const query = filterState.query.trim().toLowerCase();
    let totalVisible = 0;
    let totalModified = 0;

    for (const sec of SECTIONS) {
      const secQuestions = QUESTIONS.filter((q) => q.section === sec.id);
      let visibleInSec = 0;

      for (const q of secQuestions) {
        const row = document.getElementById(`q-row-${q.id}`);
        const modBadge = document.getElementById(`mod-badge-${q.id}`);
        const resetBtn = document.getElementById(`reset-btn-${q.id}`);
        const modified = isModified(q);
        if (modified) totalModified++;

        if (row) row.classList.toggle('is-modified', modified);
        if (modBadge) modBadge.classList.toggle('hidden', !modified);
        if (resetBtn) resetBtn.classList.toggle('hidden', !modified);

        const condVisible = isQuestionVisible(q, state);
        let filterMatch = condVisible;

        if (filterMatch && filterState.priority !== 'all') {
          filterMatch = String(q.priority) === String(filterState.priority);
        }
        if (filterMatch && filterState.onlyModified) {
          filterMatch = modified;
        }
        if (filterMatch && query) {
          const moreHay = getMoreSearchText(getMoreInfo(q));
          const hay = `${q.code} ${q.id} ${q.label} ${q.hint} ${q.target} ${moreHay}`.toLowerCase();
          filterMatch = hay.includes(query);
        }

        if (row) row.classList.toggle('hidden', !filterMatch);
        if (filterMatch) {
          visibleInSec++;
          totalVisible++;
        }
      }

      const secEl = document.getElementById(`section-${sec.id}`);
      const countEl = document.getElementById(`nav-count-${sec.id}`);
      if (secEl) secEl.classList.toggle('hidden', visibleInSec === 0);
      if (countEl) countEl.textContent = `${visibleInSec}/${secQuestions.length}`;
    }

    // Aktualizacja panelu wymiarowania i walidacji na żywo
    const validation = validateAnswers(state);
    const cap = validation.capacity;

    document.getElementById('metric-questions').textContent = `${totalVisible} / ${QUESTIONS.length}`;
    document.getElementById('metric-modified').textContent = String(totalModified);
    document.getElementById('metric-jvm').textContent = `${cap.heapGb} GB / ${cap.ramGb} GB`;
    document.getElementById('metric-disk').textContent = `~${cap.estimatedDiskGb} / ${cap.diskGb} GB`;
    document.getElementById('metric-agents').textContent = `${cap.totalAgents} (${cap.enabledGroups.length} grup)`;

    const valPanel = document.getElementById('validation-panel');
    const submitBtn = document.getElementById('btn-generate-issueops');

    valPanel.classList.remove('is-ok', 'has-warn', 'has-err');
    if (validation.issues.length === 0) {
      valPanel.classList.add('is-ok');
      valPanel.innerHTML = '<div><strong>Walidacja spójności Wazuh 5.0: OK</strong> — brak kolizji portów, poprawna alokacja sterty JVM oraz pełna zgodność parametrów TLS 1.3 i grup agentów.</div>';
      submitBtn.disabled = false;
    } else {
      const hasErr = !validation.valid;
      valPanel.classList.add(hasErr ? 'has-err' : 'has-warn');
      submitBtn.disabled = hasErr;

      valPanel.innerHTML = validation.issues
        .map(
          (iss) => `
          <div class="validation-item">
            <span><strong>[${iss.level === 'error' ? 'BŁĄD BLOKUJĄCY' : 'OSTRZEŻENIE'}]</strong> ${escapeHtml(iss.message)}</span>
            <a class="validation-jump" href="#q-row-${escapeHtml(iss.field)}">Przejdź do pola</a>
          </div>
        `
        )
        .join('');
    }
  }

  // Kompresja deflate-raw + base64url w przeglądarce (kompatybilna 1:1 z Node.js zlib.inflateRawSync)
  async function compressAnswersBase64Url() {
    const codeMap = {};
    for (const q of QUESTIONS) {
      codeMap[q.code] = state[q.id];
    }
    const jsonText = JSON.stringify({ v: 1, t: APP_CONFIG.tool, d: codeMap });

    if (typeof CompressionStream === 'function') {
      const byteStream = new Blob([jsonText]).stream().pipeThrough(new CompressionStream('deflate-raw'));
      const buf = await new Response(byteStream).arrayBuffer();
      const bytes = new Uint8Array(buf);
      let bin = '';
      for (let i = 0; i < bytes.length; i++) {
        bin += String.fromCharCode(bytes[i]);
      }
      return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    }
    return null;
  }

  async function openIssueOpsModal() {
    const validation = validateAnswers(state);
    if (!validation.valid) {
      showToast('Popraw błędy walidacji przed wygenerowaniem konfiguracji.');
      return;
    }

    const modal = document.getElementById('issueops-modal');
    const preview = document.getElementById('issueops-payload-preview');
    const statusNote = document.getElementById('issueops-url-status');
    const openLink = document.getElementById('btn-open-github-issue');

    const envName = String(state.deployment_env_name || 'wazuh5-bench').trim();
    const issueTitle = `[${APP_CONFIG.tool}-config] Generowanie konfiguracji IaC: ${envName}`;
    const compressed = await compressAnswersBase64Url();

    const modifiedCount = QUESTIONS.filter((q) => isModified(q)).length;
    const compactBody = [
      `### Automatyczne zlecenie IssueOps (${APP_CONFIG.tool}-config)`,
      `- Środowisko: \`${envName}\` (Wazuh 5.0.0 Standalone / Ubuntu 26.04 LTS)`,
      `- Odpowiedzi: **${QUESTIONS.length}** (zmodyfikowano względem secure-by-default: **${modifiedCount}**)`,
      `- Akcja docelowa: Walidacja CI i otwarcie **Pull Requesta** z katalogiem \`${APP_CONFIG.tool}-config/\``,
      '',
      compressed
        ? `<!-- QUESTIONNAIRE_PAYLOAD_V1:${compressed} -->`
        : '```json\n' + JSON.stringify({ tool: APP_CONFIG.tool, answers: state }, null, 2) + '\n```'
    ].join('\n');

    const fullIssueUrl = `https://github.com/${APP_CONFIG.repo}/issues/new?title=${encodeURIComponent(issueTitle)}&body=${encodeURIComponent(compactBody)}`;
    preview.value = compactBody;

    if (fullIssueUrl.length <= MAX_SAFE_ISSUE_URL_LEN) {
      openLink.href = fullIssueUrl;
      statusNote.textContent = `Rozmiar skompresowanego URL IssueOps: ${fullIssueUrl.length} / ${MAX_SAFE_ISSUE_URL_LEN} znaków (mieści się bezpiecznie w 1 kliknięciu bez użycia schowka).`;
    } else {
      // Automatyczny fallback do schowka powyżej ~7 KB URL
      try {
        await navigator.clipboard.writeText(compactBody);
      } catch (_e) {
        // Użytkownik może też kliknąć przycisk Kopiuj w modalu
      }
      const fallbackBody = 'Wklej poniżej zawartość skopiowaną automatycznie do schowka (Ctrl+V) i kliknij "Create":\n\n';
      openLink.href = `https://github.com/${APP_CONFIG.repo}/issues/new?title=${encodeURIComponent(issueTitle)}&body=${encodeURIComponent(fallbackBody)}`;
      statusNote.textContent = `Ładunek przekroczył limit długości URL (${fullIssueUrl.length} znaków) — treść została skopiowana do schowka. Po otwarciu GitHub Issue naciśnij Ctrl+V.`;
    }

    modal.classList.add('is-open');
  }

  async function loadRepoProfile() {
    const urls = [
      `./${APP_CONFIG.tool}-config/answers-profile.json`,
      `https://raw.githubusercontent.com/${APP_CONFIG.repo}/main/${APP_CONFIG.tool}-config/answers-profile.json`
    ];
    for (const candidateUrl of urls) {
      try {
        const resp = await fetch(candidateUrl, { cache: 'no-store' });
        if (!resp.ok) continue;
        const data = await resp.json();
        const loadedAnswers = data.answers || data;
        state = mergeWithDefaults(loadedAnswers);
        persistDraft();
        syncRowInputsFromState();
        refreshVisibilityAndMetrics();
        showToast('Wczytano aktualny profil odpowiedzi z repozytorium.');
        return;
      } catch (_err) {
        // Próbuj kolejny adres fallback
      }
    }
    showToast('Brak bezpośredniego dostępu HTTP do profilu — wybierz plik JSON z dysku.');
    document.getElementById('file-import-input').click();
  }

  function bindEvents() {
    const container = document.getElementById('sections-container');

    container.addEventListener('click', (e) => {
      const boolBtn = e.target.closest('[data-q-bool]');
      if (boolBtn) {
        const qid = boolBtn.getAttribute('data-q-bool');
        state[qid] = boolBtn.getAttribute('data-bool-val') === 'true';
        const parent = boolBtn.parentElement;
        parent.querySelectorAll('.bool-btn').forEach((b) => b.classList.remove('is-selected'));
        boolBtn.classList.add('is-selected');
        persistDraft();
        refreshVisibilityAndMetrics();
        return;
      }

      const moreBtn = e.target.closest('[data-q-more]');
      if (moreBtn) {
        const qid = moreBtn.getAttribute('data-q-more');
        const nextExpanded = !moreBtn.classList.contains('is-open');
        setMoreExpanded(qid, nextExpanded);
        syncToggleAllMoreButton();
        return;
      }

      const resetBtn = e.target.closest('[data-q-reset]');
      if (resetBtn) {
        const qid = resetBtn.getAttribute('data-q-reset');
        state[qid] = Array.isArray(defaults[qid]) ? [...defaults[qid]] : defaults[qid];
        const qObj = QUESTIONS.find((x) => x.id === qid);
        if (qObj) {
          document.getElementById(`ctrl-mount-${qid}`).innerHTML = renderControlHtml(qObj);
        }
        persistDraft();
        refreshVisibilityAndMetrics();
        showToast(`Przywrócono wartość domyślną dla ${qObj ? qObj.code : qid}`);
      }
    });

    const handleValueChange = (target) => {
      const qid = target.getAttribute('data-q-input');
      if (qid) {
        const qObj = QUESTIONS.find((x) => x.id === qid);
        if (qObj && qObj.type === 'number') {
          const parsed = Number(target.value);
          state[qid] = Number.isFinite(parsed) ? parsed : qObj.default;
        } else {
          state[qid] = target.value;
        }
        persistDraft();
        refreshVisibilityAndMetrics();
        return;
      }

      const multiId = target.getAttribute('data-q-multi');
      if (multiId) {
        const mount = document.getElementById(`ctrl-mount-${multiId}`);
        const checkedVals = Array.from(mount.querySelectorAll('input[type="checkbox"]:checked')).map((cb) => cb.value);
        state[multiId] = checkedVals;
        persistDraft();
        refreshVisibilityAndMetrics();
      }
    };

    container.addEventListener('input', (e) => handleValueChange(e.target));
    container.addEventListener('change', (e) => handleValueChange(e.target));

    document.getElementById('search-filter-input').addEventListener('input', (e) => {
      filterState.query = e.target.value;
      refreshVisibilityAndMetrics();
    });

    document.getElementById('priority-filter-select').addEventListener('change', (e) => {
      filterState.priority = e.target.value;
      refreshVisibilityAndMetrics();
    });

    document.getElementById('modified-only-checkbox').addEventListener('change', (e) => {
      filterState.onlyModified = e.target.checked;
      refreshVisibilityAndMetrics();
    });

    const toggleAllMoreBtn = document.getElementById('btn-toggle-all-more');
    if (toggleAllMoreBtn) {
      toggleAllMoreBtn.addEventListener('click', () => {
        const shouldOpen = toggleAllMoreBtn.getAttribute('aria-pressed') !== 'true';
        for (const q of QUESTIONS) {
          setMoreExpanded(q.id, shouldOpen);
        }
        syncToggleAllMoreButton();
      });
    }

    document.getElementById('btn-theme-toggle').addEventListener('click', () => {
      const cur = document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
      document.documentElement.setAttribute('data-theme', cur);
      try {
        localStorage.setItem(THEME_KEY, cur);
      } catch (_e) {}
    });

    document.getElementById('btn-load-repo-profile').addEventListener('click', loadRepoProfile);

    document.getElementById('btn-import-json').addEventListener('click', () => {
      document.getElementById('file-import-input').click();
    });

    document.getElementById('file-import-input').addEventListener('change', (e) => {
      const file = e.target.files && e.target.files[0];
      if (!file) return;
      const reader = new FileReader();
      reader.onload = () => {
        try {
          const parsed = JSON.parse(String(reader.result));
          state = mergeWithDefaults(parsed.answers || parsed);
          persistDraft();
          syncRowInputsFromState();
          refreshVisibilityAndMetrics();
          showToast(`Zaimportowano profil z pliku ${file.name}`);
        } catch (_err) {
          showToast('Nieprawidłowy plik JSON profilu odpowiedzi.');
        }
      };
      reader.readAsText(file);
      e.target.value = '';
    });

    document.getElementById('btn-export-json').addEventListener('click', () => {
      const blob = new Blob(
        [
          JSON.stringify(
            {
              schema_version: '1.0.0',
              tool: APP_CONFIG.tool,
              wazuh_version: '5.0.0',
              exported_at: new Date().toISOString(),
              answers: state
            },
            null,
            2
          )
        ],
        { type: 'application/json' }
      );
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `${APP_CONFIG.tool}-answers-profile.json`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      showToast('Pobrano plik JSON z odpowiedziami.');
    });

    document.getElementById('btn-reset-all').addEventListener('click', () => {
      if (!window.confirm('Czy na pewno przywrócić wszystkie odpowiedzi do rekomendowanych wartości secure-by-default?')) {
        return;
      }
      state = mergeWithDefaults({});
      persistDraft();
      syncRowInputsFromState();
      refreshVisibilityAndMetrics();
      showToast('Przywrócono pełny profil secure-by-default.');
    });

    document.getElementById('btn-generate-issueops').addEventListener('click', openIssueOpsModal);

    document.getElementById('btn-close-modal').addEventListener('click', () => {
      document.getElementById('issueops-modal').classList.remove('is-open');
    });

    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        const modal = document.getElementById('issueops-modal');
        if (modal && modal.classList.contains('is-open')) {
          modal.classList.remove('is-open');
        }
      }
    });

    document.getElementById('validation-panel').addEventListener('click', (e) => {
      const jump = e.target.closest('.validation-jump');
      if (!jump) return;
      const targetId = (jump.getAttribute('href') || '').replace(/^#/, '');
      const targetEl = targetId ? document.getElementById(targetId) : null;
      if (targetEl && targetEl.classList.contains('hidden')) {
        filterState = { query: '', priority: 'all', onlyModified: false };
        document.getElementById('search-filter-input').value = '';
        document.getElementById('priority-filter-select').value = 'all';
        document.getElementById('modified-only-checkbox').checked = false;
        refreshVisibilityAndMetrics();
      }
    });

    document.getElementById('btn-copy-payload').addEventListener('click', async () => {
      const preview = document.getElementById('issueops-payload-preview');
      try {
        await navigator.clipboard.writeText(preview.value);
        showToast('Skopiowano ładunek zgłoszenia do schowka.');
      } catch (_e) {
        preview.select();
        document.execCommand('copy');
        showToast('Skopiowano ładunek do schowka.');
      }
    });

    document.getElementById('issueops-modal').addEventListener('click', (e) => {
      if (e.target.id === 'issueops-modal') {
        e.currentTarget.classList.remove('is-open');
      }
    });

    if (typeof IntersectionObserver === 'function') {
      const observer = new IntersectionObserver(
        (entries) => {
          for (const entry of entries) {
            if (entry.isIntersecting) {
              const secId = entry.target.getAttribute('data-sec-id');
              document.querySelectorAll('.nav-link').forEach((lnk) => {
                lnk.classList.toggle('active', lnk.id === `nav-${secId}`);
              });
              break;
            }
          }
        },
        { rootMargin: '-18% 0px -68% 0px', threshold: 0 }
      );
      document.querySelectorAll('.section-block').forEach((secEl) => observer.observe(secEl));
    }
  }

  buildInitialDom();
  bindEvents();
  refreshVisibilityAndMetrics();
})();
