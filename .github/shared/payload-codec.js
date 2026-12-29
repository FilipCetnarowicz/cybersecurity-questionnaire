'use strict';

/**
 * Uniwersalny koder/dekoder ładunków odpowiedzi dla IssueOps (Node.js 22+).
 * Obsługuje:
 *  1. Skompresowany blok WAZUH_PAYLOAD_V1 (deflate-raw + base64url) mieszczący
 *     150+ odpowiedzi w limicie ~1.5–2.5 KB dla URL GitHub Issues (uniknięcie HTTP 414).
 *  2. Jawny blok JSON ```json ... ``` (fallback schowka dla bardzo długich pól tekstowych).
 */

const zlib = require('node:zlib');

function toBase64Url(buf) {
  return buf
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

function fromBase64Url(str) {
  let base64 = str.trim().replace(/-/g, '+').replace(/_/g, '/');
  while (base64.length % 4 !== 0) {
    base64 += '=';
  }
  return Buffer.from(base64, 'base64');
}

function encodeAnswersPayload(toolName, answersObj, questionsList) {
  const codeMap = {};
  for (const q of questionsList) {
    if (Object.prototype.hasOwnProperty.call(answersObj, q.id)) {
      codeMap[q.code] = answersObj[q.id];
    }
  }
  const envelope = {
    v: 1,
    t: toolName,
    d: codeMap
  };
  const jsonBytes = Buffer.from(JSON.stringify(envelope), 'utf8');
  const deflated = zlib.deflateRawSync(jsonBytes, { level: 9 });
  return toBase64Url(deflated);
}

function decodeAnswersFromCodeMap(codeMap, questionsList, defaultsObj) {
  const resolved = { ...defaultsObj };
  const byCode = new Map(questionsList.map((q) => [q.code, q.id]));
  const byId = new Set(questionsList.map((q) => q.id));

  for (const [key, val] of Object.entries(codeMap || {})) {
    if (byCode.has(key)) {
      resolved[byCode.get(key)] = val;
    } else if (byId.has(key)) {
      resolved[key] = val;
    }
  }
  return resolved;
}

function parseIssueBodyPayload(issueBody, questionsList, defaultsObj) {
  const text = String(issueBody || '');

  // Wariant 1: skompresowany znacznik PAYLOAD_B64URL
  const compressedMatch = text.match(/<!--\s*QUESTIONNAIRE_PAYLOAD_V1:([A-Za-z0-9_-]+)\s*-->/) ||
    text.match(/PAYLOAD_V1:([A-Za-z0-9_-]{20,})/);

  if (compressedMatch) {
    const rawBuf = fromBase64Url(compressedMatch[1]);
    const inflated = zlib.inflateRawSync(rawBuf).toString('utf8');
    const parsed = JSON.parse(inflated);
    const dataMap = parsed.d || parsed.answers || parsed;
    return {
      tool: parsed.t || parsed.tool || 'wazuh',
      answers: decodeAnswersFromCodeMap(dataMap, questionsList, defaultsObj)
    };
  }

  // Wariant 2: blok kodu ```json ... ``` ze schowka (fallback)
  const jsonBlockMatch = text.match(/```json\s*([\s\S]*?)```/);
  if (jsonBlockMatch) {
    const parsed = JSON.parse(jsonBlockMatch[1].trim());
    const dataMap = parsed.answers || parsed.d || parsed;
    return {
      tool: parsed.tool || parsed.t || 'wazuh',
      answers: decodeAnswersFromCodeMap(dataMap, questionsList, defaultsObj)
    };
  }

  // Wariant 3: czysty JSON
  const trimmed = text.trim();
  if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
    const parsed = JSON.parse(trimmed);
    const dataMap = parsed.answers || parsed.d || parsed;
    return {
      tool: parsed.tool || parsed.t || 'wazuh',
      answers: decodeAnswersFromCodeMap(dataMap, questionsList, defaultsObj)
    };
  }

  throw new Error('Nie znaleziono poprawnego ładunku odpowiedzi (PAYLOAD_V1 lub bloku JSON) w treści zgłoszenia.');
}

module.exports = {
  toBase64Url,
  fromBase64Url,
  encodeAnswersPayload,
  decodeAnswersFromCodeMap,
  parseIssueBodyPayload
};
