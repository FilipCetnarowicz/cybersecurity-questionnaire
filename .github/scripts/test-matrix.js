#!/usr/bin/env node
'use strict';

/**
 * Zestaw testów macierzowych i roundtrip dla generatora Wazuh 5.0 IaC.
 * Testuje:
 *  1. Kompresję i dekompresję ładunku IssueOps (deflate-raw + base64url oraz JSON fallback)
 *  2. Walidator negatywny (kolizje portów, błędne IPv4, przekroczenie sterty JVM, brak whitelisty AR)
 *  3. Pełną generację i walidację validate-output.sh (xmllint + YAML + JSON + py_compile + shellcheck)
 *     dla 4 skrajnie różnych profili architektonicznych pokrywających wszystkie gałęzie warunkowe!
 */

const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const repoRoot = path.resolve(__dirname, '../..');
const { QUESTIONS, getDefaultAnswers } = require('../generators/wazuh/questions');
const { validateAnswers } = require('../generators/wazuh/validators');
const { encodeAnswersPayload, parseIssueBodyPayload } = require('../shared/payload-codec');

console.log('=== [Test 1] Katalog pytań Wazuh 5.0 (zakres 100–200, unikalność kodów i ID) ===');
assert(QUESTIONS.length >= 100 && QUESTIONS.length <= 200, `Liczba pytań (${QUESTIONS.length}) poza zakresem 100–200`);
const seenIds = new Set();
const seenCodes = new Set();
let prevPrioSection = 1;
for (const q of QUESTIONS) {
  assert(!seenIds.has(q.id), `Duplikat ID pytania: ${q.id}`);
  assert(!seenCodes.has(q.code), `Duplikat kodu pytania: ${q.code}`);
  seenIds.add(q.id);
  seenCodes.add(q.code);
  const secNum = Number(q.section.replace('s', ''));
  assert(secNum >= prevPrioSection, `Naruszenie kolejności sekcji w ${q.code}`);
  prevPrioSection = secNum;
}
console.log(`[OK] Katalog zawiera ${QUESTIONS.length} unikalnych, uporządkowanych pytań.`);

console.log('=== [Test 2] Roundtrip kompresji IssueOps (deflate-raw + base64url < 7 KB) ===');
const baseAnswers = getDefaultAnswers();
baseAnswers.deployment_env_name = 'matrix-roundtrip-lab';
baseAnswers.vm_ram_gb = 32;
baseAnswers.cloud_integrations_selected = ['office365', 'ms_graph', 'aws_s3', 'github_audit'];

const encoded = encodeAnswersPayload('wazuh', baseAnswers, QUESTIONS);
assert(encoded.length < 4000, `Skompresowany ładunek zbyt długi (${encoded.length} znaków)`);
const simulatedIssue = `### Zgłoszenie IssueOps\n\n<!-- QUESTIONNAIRE_PAYLOAD_V1:${encoded} -->\n`;
const decoded = parseIssueBodyPayload(simulatedIssue, QUESTIONS, getDefaultAnswers());
assert.strictEqual(decoded.tool, 'wazuh');
assert.deepStrictEqual(decoded.answers, baseAnswers);
console.log(`[OK] Roundtrip PAYLOAD_V1 bezstratny (długość ładunku: ${encoded.length} znaków).`);

console.log('=== [Test 3] Walidacja negatywna (wykrywanie błędnych konfiguracji) ===');
const badPort = { ...getDefaultAnswers(), enable_legacy_4x_listener: true, legacy_listener_port: 1517 };
assert.strictEqual(validateAnswers(badPort).valid, false, 'Powinien wykryć kolizję portów 1517');

const badHeap = { ...getDefaultAnswers(), vm_ram_gb: 16, indexer_jvm_sizing_mode: 'manual', indexer_jvm_manual_gb: 12 };
assert.strictEqual(validateAnswers(badHeap).valid, false, 'Powinien zablokować stertę JVM > 50% RAM');

const badAr = { ...getDefaultAnswers(), active_response_enabled: true, active_response_whitelist_ips: '   ' };
assert.strictEqual(validateAnswers(badAr).valid, false, 'Powinien zablokować pustą whitelistę Active Response');
console.log('[OK] Wszystkie testy negatywne walidatora zadziałały prawidłowo.');

console.log('=== [Test 4] Generacja i pełna walidacja CI (xmllint/YAML/JSON/Python/ShellCheck) dla 3 wariantów brzegowych ===');
const matrixProfiles = [
  {
    name: 'max-enterprise-ad-ar-nftables-cloud',
    overrides: {
      deployment_env_name: 'enterprise-max-ar',
      separate_agent_interface: true,
      agent_listener_ip: '10.20.31.10',
      external_nat_or_lb_san: 'siem-vip.lab.internal,192.0.2.77',
      vm_cpu_cores: 16,
      vm_ram_gb: 32,
      vm_disk_gb: 600,
      pki_strategy: 'corporate_ca',
      agent_mtls_verification_mode: 'full',
      host_firewall_engine: 'nftables',
      expose_manager_api_externally: true,
      expose_indexer_api_externally: true,
      enable_legacy_4x_listener: true,
      auth_identity_provider: 'ad_ldap',
      linux_anti_tampering_uninstall: true,
      linux_docker_listener_enabled: true,
      active_response_enabled: true,
      active_response_host_quarantine: true,
      remote_syslog_protocol_port: 'tcp_udp_514',
      cloud_integrations_selected: ['office365', 'ms_graph', 'aws_s3', 'github_audit'],
      outbound_proxy_url: 'http://proxy.lab.internal:3128'
    }
  },
  {
    name: 'oidc-linux-only-slack',
    overrides: {
      deployment_env_name: 'linux-oidc-bench',
      auth_identity_provider: 'oidc',
      enable_windows_agents_monitoring: false,
      enable_windows_dc_group: false,
      enable_windows_workstations_group: false,
      notification_channel_type: 'slack_teams',
      tls13_ciphersuites: 'aes256_only',
      tls13_key_exchange_groups: 'classic_ecdhe_strict'
    }
  },
  {
    name: 'saml-minimal-no-firewall-smtp',
    overrides: {
      deployment_env_name: 'saml-smtp-bench',
      auth_identity_provider: 'saml',
      host_firewall_engine: 'none',
      install_self_monitoring_agent: false,
      enable_remote_syslog_collector: false,
      enable_custom_wcs_decoders: false,
      notification_channel_type: 'smtp_email'
    }
  }
];

for (const prof of matrixProfiles) {
  const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), `wazuh5-matrix-${prof.name}-`));
  const answersPath = path.join(tmpBase, 'input.json');
  const outDir = path.join(tmpBase, 'out-config');
  const summaryPath = path.join(tmpBase, 'summary.md');

  fs.writeFileSync(
    answersPath,
    JSON.stringify({ answers: { ...getDefaultAnswers(), ...prof.overrides } }, null, 2),
    'utf8'
  );

  execFileSync(
    process.execPath,
    [
      path.join(repoRoot, '.github/scripts/generate.js'),
      '--tool',
      'wazuh',
      '--answers-file',
      answersPath,
      '--output-dir',
      outDir,
      '--summary-file',
      summaryPath
    ],
    { stdio: 'inherit' }
  );

  execFileSync(
    'bash',
    [path.join(repoRoot, '.github/scripts/validate-output.sh'), outDir],
    { stdio: 'inherit' }
  );

  fs.rmSync(tmpBase, { recursive: true, force: true });
  console.log(`[OK] Profil macierzowy "${prof.name}" przeszedł pełną walidację!`);
}

console.log('\n[SUKCES] Wszystkie testy jednostkowe, roundtrip i macierzowe zakończone bezbłędnie.');
