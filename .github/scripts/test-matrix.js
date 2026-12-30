#!/usr/bin/env node
'use strict';

/**
 * Kompleksowy zestaw testów jednostkowych, pokrycia pytań, walidatora i macierzy CI dla Wazuh 5.0 IaC.
 * Weryfikuje:
 *  1. Katalog pytań (100–200, unikalność, 100% pokrycia wszystkich pytań w modułach generatora/walidatora, zero wzmianek o 4.x)
 *  2. Rekurencyjną widoczność łańcuchowych reguł showIf (wielopoziomowe zależności rodzic -> dziecko -> wnuk)
 *  3. Bezstratny roundtrip kompresji IssueOps (deflate-raw + base64url < 7 KB)
 *  4. Rygorystyczną walidację negatywną (kolizje portów, błędne CIDR, wstrzyknięcia powłoki/XML, limity JVM i batch)
 *  5. Pełną generację + validate-output.sh + deploy.sh --dry-run dla 4 skrajnie różnych profili architektonicznych.
 */

const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const repoRoot = path.resolve(__dirname, '../..');
const { QUESTIONS, isQuestionVisible, getDefaultAnswers } = require('../generators/wazuh/questions');
const { QUESTION_MORE_INFO } = require('../generators/wazuh/more-info');
const { validateAnswers } = require('../generators/wazuh/validators');
const { encodeAnswersPayload, parseIssueBodyPayload } = require('../shared/payload-codec');

console.log('=== [Test 1] Katalog pytań Wazuh 5.0 (zakres 100–200, unikalność, 100% pokrycia w kodzie i opisach MORE, zero 4.x) ===');
assert(QUESTIONS.length >= 100 && QUESTIONS.length <= 200, `Liczba pytań (${QUESTIONS.length}) poza zakresem 100–200`);

const generatorSources = [
  fs.readFileSync(path.join(repoRoot, '.github/generators/wazuh/validators.js'), 'utf8'),
  ...fs
    .readdirSync(path.join(repoRoot, '.github/generators/wazuh/modules'))
    .filter((f) => f.endsWith('.js'))
    .map((f) => fs.readFileSync(path.join(repoRoot, '.github/generators/wazuh/modules', f), 'utf8'))
].join('\n');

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

  assert(!/4\.x/i.test(`${q.id} ${q.label} ${q.hint} ${q.target}`), `Niedozwolone odniesienie do 4.x w pytaniu ${q.code}`);
  assert(
    generatorSources.includes(q.id),
    `Martwe pytanie bez pokrycia w modułach generatora lub walidatorze: ${q.code} (${q.id})`
  );

  const more = QUESTION_MORE_INFO[q.id];
  assert(more && typeof more === 'object', `Brak rozszerzonego opisu MORE dla pytania ${q.code} (${q.id})`);
  assert(
    typeof more.what === 'string' && more.what.trim().length >= 40 &&
    typeof more.why === 'string' && more.why.trim().length >= 40 &&
    typeof more.tip === 'string' && more.tip.trim().length >= 25,
    `Niekompletny lub zbyt krótki opis MORE (what/why/tip) dla ${q.code} (${q.id})`
  );
  assert(!/4\.x/i.test(`${more.what} ${more.why} ${more.tip}`), `Niedozwolone odniesienie do 4.x w opisie MORE dla ${q.code}`);
}
for (const moreKey of Object.keys(QUESTION_MORE_INFO)) {
  assert(seenIds.has(moreKey), `Osierocony klucz w more-info.js nieodpowiadający żadnemu pytaniu: ${moreKey}`);
}
console.log(`[OK] Katalog zawiera ${QUESTIONS.length} unikalnych pytań — 100% pokrycia w generatorze i 100% prostych opisów MORE, 0 martwych pytań.`);

console.log('=== [Test 2] Wielopoziomowe łańcuchy widoczności warunkowej showIf ===');
const chainAnswers = {
  ...getDefaultAnswers(),
  enable_linux_agents_monitoring: false,
  enable_linux_dmz_group: true,
  linux_sca_cis_enabled: true,
  enable_windows_agents_monitoring: false,
  enable_windows_dc_group: true
};
const qWebLogs = QUESTIONS.find((q) => q.id === 'linux_web_server_logs_paths');
const qScaInt = QUESTIONS.find((q) => q.id === 'linux_sca_interval');
const qWinDcDns = QUESTIONS.find((q) => q.id === 'windows_dc_dns_and_ad_channels');
assert.strictEqual(isQuestionVisible(qWebLogs, chainAnswers), false, 'Q087 musi być ukryte gdy Q078=false');
assert.strictEqual(isQuestionVisible(qScaInt, chainAnswers), false, 'Q091 musi być ukryte gdy Q078=false');
assert.strictEqual(isQuestionVisible(qWinDcDns, chainAnswers), false, 'Q102 musi być ukryte gdy Q094=false');
console.log('[OK] Rekurencyjna ewaluacja wielopoziomowych warunków showIf działa bezbłędnie.');

console.log('=== [Test 3] Roundtrip kompresji IssueOps (deflate-raw + base64url < 7 KB) ===');
const baseAnswers = getDefaultAnswers();
baseAnswers.deployment_env_name = 'matrix-roundtrip-lab';
baseAnswers.vm_ram_gb = 32;
baseAnswers.cloud_integrations_selected = ['office365', 'ms_graph', 'aws_s3', 'azure_logs', 'gcp_pubsub', 'github_audit'];

const encoded = encodeAnswersPayload('wazuh', baseAnswers, QUESTIONS);
assert(encoded.length < 4000, `Skompresowany ładunek zbyt długi (${encoded.length} znaków)`);
const simulatedIssue = `### Zgłoszenie IssueOps\n\n<!-- QUESTIONNAIRE_PAYLOAD_V1:${encoded} -->\n`;
const decoded = parseIssueBodyPayload(simulatedIssue, QUESTIONS, getDefaultAnswers());
assert.strictEqual(decoded.tool, 'wazuh');
assert.deepStrictEqual(decoded.answers, baseAnswers);
console.log(`[OK] Roundtrip PAYLOAD_V1 bezstratny (długość ładunku: ${encoded.length} znaków).`);

console.log('=== [Test 4] Walidacja negatywna (kolizje portów, CIDR, wstrzyknięcia, limity JVM i batch) ===');
assert.strictEqual(
  validateAnswers({ ...getDefaultAnswers(), dashboard_port: 1517 }).valid,
  false,
  'Powinien wykryć kolizję portów Dashboard vs Agent HTTPS 1517'
);
assert.strictEqual(
  validateAnswers({ ...getDefaultAnswers(), ssh_port_ubuntu: 514, enable_remote_syslog_collector: true }).valid,
  false,
  'Powinien wykryć kolizję portu SSH z kolektorem Rsyslog 514'
);
assert.strictEqual(
  validateAnswers({ ...getDefaultAnswers(), vm_ram_gb: 16, indexer_jvm_sizing_mode: 'manual', indexer_jvm_manual_gb: 12 }).valid,
  false,
  'Powinien zablokować stertę JVM > 50% RAM'
);
assert.strictEqual(
  validateAnswers({ ...getDefaultAnswers(), active_response_enabled: true, active_response_whitelist_ips: '   ' }).valid,
  false,
  'Powinien zablokować pustą whitelistę Active Response'
);
assert.strictEqual(
  validateAnswers({ ...getDefaultAnswers(), allowed_dashboard_cidrs: '10.20.10.0/99' }).valid,
  false,
  'Powinien zablokować niepoprawną maskę CIDR /99'
);
assert.strictEqual(
  validateAnswers({ ...getDefaultAnswers(), deployment_env_name: 'bad; rm -rf /' }).valid,
  false,
  'Powinien zablokować znaki powłoki w identyfikatorze środowiska'
);
assert.strictEqual(
  validateAnswers({ ...getDefaultAnswers(), linux_fim_custom_paths: '/opt/app";reboot' }).valid,
  false,
  'Powinien zablokować znaki specjalne w ścieżkach FIM'
);
assert.strictEqual(
  validateAnswers({ ...getDefaultAnswers(), agent_batch_profile: 'high_throughput', https_max_body_size: '5M' }).valid,
  false,
  'Powinien zablokować max_body_size równy rozmiarowi paczki batch 5M'
);
console.log('[OK] Wszystkie 8 testów negatywnych walidatora zadziałało prawidłowo.');

console.log('=== [Test 5] Generacja + validate-output.sh + deploy.sh --dry-run dla 4 profili brzegowych ===');
const matrixProfiles = [
  {
    name: 'default-secure-baseline',
    overrides: {}
  },
  {
    name: 'max-enterprise-ad-ar-nftables-all6clouds',
    overrides: {
      deployment_env_name: 'enterprise-max-ar',
      separate_agent_interface: true,
      agent_listener_ip: '10.20.31.10',
      external_nat_or_lb_san: 'siem-vip.lab.internal,192.0.2.77',
      vm_cpu_cores: 16,
      vm_ram_gb: 32,
      vm_disk_gb: 800,
      pki_strategy: 'corporate_ca',
      agent_mtls_verification_mode: 'full',
      host_firewall_engine: 'nftables',
      expose_manager_api_externally: true,
      expose_indexer_api_externally: true,
      auth_identity_provider: 'ad_ldap',
      linux_anti_tampering_uninstall: true,
      linux_docker_listener_enabled: true,
      active_response_enabled: true,
      active_response_host_quarantine: true,
      remote_syslog_protocol_port: 'tcp_udp_514',
      cloud_integrations_selected: ['office365', 'ms_graph', 'aws_s3', 'azure_logs', 'gcp_pubsub', 'github_audit'],
      outbound_proxy_url: 'http://proxy.lab.internal:3128'
    }
  },
  {
    name: 'oidc-linux-only-ecdsa-tls6514-slack',
    overrides: {
      deployment_env_name: 'linux-oidc-bench',
      local_ca_key_algo: 'ecdsa_p384',
      local_cert_validity_days: 730,
      agents_disconnection_time: '2m',
      auth_identity_provider: 'oidc',
      create_pentest_auditor_role: false,
      enable_windows_agents_monitoring: false,
      enable_windows_dc_group: false,
      enable_windows_workstations_group: false,
      remote_syslog_protocol_port: 'tls_6514',
      notification_channel_type: 'slack_teams',
      notification_min_severity: '1',
      tls13_ciphersuites: 'aes256_only',
      tls13_key_exchange_groups: 'classic_ecdhe_strict'
    }
  },
  {
    name: 'saml-minimal-no-firewall-smtp',
    overrides: {
      deployment_env_name: 'saml-smtp-bench',
      auth_identity_provider: 'saml',
      auth_disable_shared_password: false,
      host_firewall_engine: 'none',
      install_self_monitoring_agent: false,
      enable_remote_syslog_collector: false,
      enable_custom_wcs_decoders: false,
      notification_channel_type: 'smtp_email',
      notification_target_endpoint: 'smtp.lab.internal:587'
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

  execFileSync('bash', [path.join(repoRoot, '.github/scripts/validate-output.sh'), outDir], { stdio: 'inherit' });
  execFileSync('bash', [path.join(outDir, 'deploy.sh'), '--dry-run'], { stdio: 'inherit' });

  fs.rmSync(tmpBase, { recursive: true, force: true });
  console.log(`[OK] Profil macierzowy "${prof.name}" przeszedł pełną walidację i symulację deploy.sh --dry-run!`);
}

console.log('\n[SUKCES] Wszystkie testy jednostkowe, pokrycia pytań, roundtrip i macierzowe zakończone bezbłędnie.');
