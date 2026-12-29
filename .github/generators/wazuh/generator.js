'use strict';

/**
 * Główny agregator generatora Wazuh 5.0 IaC (.github/generators/wazuh/generator.js).
 * Łączy odpowiedzi z wartościami domyślnymi secure-by-default, przeprowadza pełną
 * walidację spójności i składa wszystkie wygenerowane pliki dla katalogu wazuh-config/.
 */

const { QUESTIONS, SECTIONS, getDefaultAnswers } = require('./questions');
const { validateAnswers } = require('./validators');
const { buildCoreConfigFiles } = require('./modules/01-core-configs');
const { buildAgentGroupFiles } = require('./modules/02-agent-groups');
const { buildDetectionAndArFiles } = require('./modules/03-detections-and-ar');
const { buildApiPayloadFiles } = require('./modules/04-api-payloads');
const { buildScriptsAndDocsFiles } = require('./modules/05-scripts-and-docs');

function normalizeAnswers(inputAnswers) {
  const defaults = getDefaultAnswers();
  const merged = { ...defaults };

  if (inputAnswers && typeof inputAnswers === 'object') {
    for (const q of QUESTIONS) {
      if (!Object.prototype.hasOwnProperty.call(inputAnswers, q.id)) continue;
      const raw = inputAnswers[q.id];
      if (q.type === 'boolean') {
        merged[q.id] = raw === true || raw === 'true' || raw === 'yes' || raw === 1;
      } else if (q.type === 'number') {
        const num = Number(raw);
        merged[q.id] = Number.isFinite(num) ? num : q.default;
      } else if (q.type === 'multiselect') {
        merged[q.id] = Array.isArray(raw) ? raw.map(String) : [];
      } else {
        merged[q.id] = String(raw ?? '');
      }
    }
  }
  return merged;
}

function generateWazuhConfigBundle(inputAnswers, meta = {}) {
  const answers = normalizeAnswers(inputAnswers);
  const validation = validateAnswers(answers);

  if (!validation.valid) {
    const errList = validation.issues
      .filter((i) => i.level === 'error')
      .map((i) => `- [${i.field}] ${i.message}`)
      .join('\n');
    throw new Error(`Walidacja odpowiedzi Wazuh 5.0 zakończona błędem:\n${errList}`);
  }

  const profileJson = JSON.stringify(
    {
      schema_version: '1.0.0',
      tool: 'wazuh',
      wazuh_version: '5.0.0',
      target_os: 'Ubuntu 26.04 LTS',
      profile_name: meta.profileName || answers.deployment_env_name,
      question_count: QUESTIONS.length,
      section_count: SECTIONS.length,
      answers
    },
    null,
    2
  ) + '\n';

  const files = {
    'answers-profile.json': profileJson,
    ...buildCoreConfigFiles(answers),
    ...buildAgentGroupFiles(answers),
    ...buildDetectionAndArFiles(answers),
    ...buildApiPayloadFiles(answers),
    ...buildScriptsAndDocsFiles(answers)
  };

  return {
    answers,
    validation,
    files
  };
}

module.exports = {
  SECTIONS,
  QUESTIONS,
  normalizeAnswers,
  generateWazuhConfigBundle
};
