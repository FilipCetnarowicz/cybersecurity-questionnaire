#!/usr/bin/env node
'use strict';

/**
 * Uniwersalny CLI runner generatorów IaC (.github/scripts/generate.js).
 * Obsługuje obecny moduł "wazuh" oraz przyszłe narzędzia w .github/generators/<tool>/.
 *
 * Tryby wywołania:
 *   node .github/scripts/generate.js --tool wazuh --baseline
 *   node .github/scripts/generate.js --tool wazuh --answers-file path/to/answers.json
 *   node .github/scripts/generate.js --tool wazuh --issue-body-file /tmp/issue.txt --summary-file /tmp/pr-body.md
 */

const fs = require('node:fs');
const path = require('node:path');
const { parseIssueBodyPayload } = require('../shared/payload-codec');

function parseArgs(argv) {
  const opts = {
    tool: 'wazuh',
    baseline: false,
    answersFile: '',
    issueBodyFile: '',
    outputDir: '',
    summaryFile: ''
  };
  for (let i = 2; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--tool' && argv[i + 1]) {
      opts.tool = argv[++i];
    } else if (arg === '--baseline') {
      opts.baseline = true;
    } else if (arg === '--answers-file' && argv[i + 1]) {
      opts.answersFile = argv[++i];
    } else if (arg === '--issue-body-file' && argv[i + 1]) {
      opts.issueBodyFile = argv[++i];
    } else if (arg === '--output-dir' && argv[i + 1]) {
      opts.outputDir = argv[++i];
    } else if (arg === '--summary-file' && argv[i + 1]) {
      opts.summaryFile = argv[++i];
    }
  }
  return opts;
}

function main() {
  const opts = parseArgs(process.argv);
  const repoRoot = path.resolve(__dirname, '../..');
  const toolSlug = opts.tool.toLowerCase().replace(/[^a-z0-9_-]/g, '');
  const generatorDir = path.join(repoRoot, '.github', 'generators', toolSlug);

  if (!fs.existsSync(path.join(generatorDir, 'generator.js'))) {
    throw new Error(`Nie znaleziono modułu generatora dla narzędzia "${toolSlug}" w ${generatorDir}`);
  }

  const toolGen = require(path.join(generatorDir, 'generator.js'));
  const questionsModule = require(path.join(generatorDir, 'questions.js'));
  const defaults = questionsModule.getDefaultAnswers();

  let inputAnswers = defaults;

  if (opts.baseline) {
    inputAnswers = defaults;
  } else if (opts.answersFile) {
    const rawJson = JSON.parse(fs.readFileSync(path.resolve(opts.answersFile), 'utf8'));
    inputAnswers = rawJson.answers || rawJson;
  } else if (opts.issueBodyFile || process.env.ISSUE_BODY) {
    const bodyText = opts.issueBodyFile
      ? fs.readFileSync(path.resolve(opts.issueBodyFile), 'utf8')
      : process.env.ISSUE_BODY;
    const parsed = parseIssueBodyPayload(bodyText, questionsModule.QUESTIONS, defaults);
    inputAnswers = parsed.answers;
  }

  const generateFn =
    toolGen.generateBundle ||
    toolGen.generateWazuhConfigBundle;

  const result = generateFn(inputAnswers);
  const outDir = opts.outputDir
    ? path.resolve(opts.outputDir)
    : path.join(repoRoot, `${toolSlug}-config`);

  // Wyczyszczenie poprzedniej zawartości <tool>-config/, aby wyłączone moduły zniknęły w git diff
  if (fs.existsSync(outDir)) {
    fs.rmSync(outDir, { recursive: true, force: true });
  }
  fs.mkdirSync(outDir, { recursive: true });

  const writtenPaths = [];
  for (const [relPath, content] of Object.entries(result.files)) {
    const fullPath = path.join(outDir, relPath);
    fs.mkdirSync(path.dirname(fullPath), { recursive: true });
    fs.writeFileSync(fullPath, content, 'utf8');
    if (relPath.endsWith('.sh') || relPath.endsWith('.py')) {
      fs.chmodSync(fullPath, 0o755);
    }
    writtenPaths.push(relPath);
  }

  // Zliczanie różnic względem domyślnego profilu secure-by-default
  const changedQuestions = [];
  for (const q of questionsModule.QUESTIONS) {
    const defStr = JSON.stringify(defaults[q.id]);
    const curStr = JSON.stringify(result.answers[q.id]);
    if (defStr !== curStr) {
      changedQuestions.push({
        code: q.code,
        id: q.id,
        label: q.label,
        defaultVal: defaults[q.id],
        newVal: result.answers[q.id]
      });
    }
  }

  if (opts.summaryFile) {
    const cap = result.validation.capacity;
    const warningsMd = result.validation.issues.length
      ? result.validation.issues.map((i) => `- **${i.level.toUpperCase()}** (\`${i.field}\`): ${i.message}`).join('\n')
      : '- Brak ostrzeżeń — pełna spójność zasobów i portów.';

    const changesMd = changedQuestions.length
      ? changedQuestions
          .slice(0, 40)
          .map((c) => `| \`${c.code}\` | \`${c.id}\` | \`${JSON.stringify(c.defaultVal)}\` | \`${JSON.stringify(c.newVal)}\` |`)
          .join('\n')
      : '| — | Wszystkie odpowiedzi zgodne z referencyjnym profilem `secure-by-default` | — | — |';

    const summary = `## Wygenerowana konfiguracja IaC — \`${result.answers.deployment_env_name}\` (\`${toolSlug}-config/\`)

- **Platforma docelowa**: Wazuh 5.0.0 Standalone na Ubuntu 26.04 LTS (natywny APT + Bash IaC)
- **Liczba wygenerowanych plików**: **${writtenPaths.length}**
- **Łączna liczba pytań w profilu**: **${questionsModule.QUESTIONS.length}** (zmodyfikowano względem \`secure-by-default\`: **${changedQuestions.length}**)
- **Wymiarowanie**: ${cap.ramGb} GB RAM -> JVM Heap \`-Xms${cap.heapGb}g -Xmx${cap.heapGb}g\`, szacowane użycie dysku: ~${cap.estimatedDiskGb} GB / ${cap.diskGb} GB, grupy agentów: ${cap.enabledGroups.map((g) => `\`${g}\``).join(', ')}

### Ostrzeżenia i notatki walidatora zasobów
${warningsMd}

### Odchylenia od profilu bazowego \`secure-by-default\`
| Kod | Parametr | Domyślnie | Wybrano |
| --- | --- | --- | --- |
${changesMd}
`;
    fs.writeFileSync(path.resolve(opts.summaryFile), summary, 'utf8');
  }

  console.log(`[OK] Wygenerowano ${writtenPaths.length} plików w katalogu ${outDir}`);
}

main();
