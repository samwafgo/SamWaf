#!/usr/bin/env node
/**
 * 发版前辅助脚本：扫描上一 tag 到 HEAD 的提交与 upgrade_notes.yaml 增量，
 * 在 release_notes/<tag>.json 生成双语草稿骨架，供人工/Agent 润色后随版本提交。
 *
 * 用法：
 *   node .github/scripts/gen_release_notes_draft.cjs v1.3.26-beta.1
 *   node .github/scripts/gen_release_notes_draft.cjs v1.3.26-beta.1 --from v1.3.25-beta.15
 */
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const credits = require('./release_acknowledgements.cjs');
const notes = require('./release_notes.cjs');

const STABLE_TAG = /^v\d+\.\d+\.\d+$/;

function git(...args) {
  return execFileSync('git', args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
}

/**
 * 为尚未打 tag 的目标版本计算基线 tag（基于 HEAD）：
 * - 正式版（vX.Y.Z）：自动排除所有含 '-' 的预发布 tag，跨过整批 beta 直指上一正式版；
 * - 测试版（vX.Y.Z-beta.N）：取最近的相邻 tag。
 */
function resolveDraftBaseline(targetTag, runGit = git) {
  const args = ['describe', '--tags', '--abbrev=0', '--match', 'v[0-9]*', '--exclude', targetTag];
  if (STABLE_TAG.test(targetTag)) args.push('--exclude', '*-*');
  try {
    return runGit(...args, 'HEAD');
  } catch (error) {
    const tags = runGit('tag', '--merged', 'HEAD').split('\n').filter(Boolean);
    const candidates = tags.filter((t) => t !== targetTag && (!STABLE_TAG.test(targetTag) || STABLE_TAG.test(t)));
    if (candidates.length) throw error;
    return '';
  }
}

function stripConventionalPrefix(subject) {
  return subject.replace(/^(?:feat|fix|perf|refactor|chore|style|build|ci)(?:\(([^)]+)\))?!?:\s*/i, (_, scope) =>
    scope ? `${scope}: ` : '',
  );
}

function extractPrNumber(subject) {
  const m = subject.match(/\(#(\d+)\)\s*$/);
  return m ? Number(m[1]) : undefined;
}

function main() {
  const args = process.argv.slice(2);
  const tag = args.find((a) => !a.startsWith('--'));
  if (!tag || !/^v\d+\.\d+\.\d+/.test(tag)) {
    console.error('Usage: node .github/scripts/gen_release_notes_draft.cjs <vX.Y.Z[-beta.N]> [--from <prevTag>] [--force]');
    process.exit(1);
  }
  const fromIdx = args.indexOf('--from');
  const force = args.includes('--force');
  const fromTag = fromIdx >= 0 && args[fromIdx + 1] ? args[fromIdx + 1] : resolveDraftBaseline(tag, git);

  const outDir = path.join(process.cwd(), 'release_notes');
  const outPath = path.join(outDir, `${tag}.json`);
  if (fs.existsSync(outPath) && !force) {
    console.error(`Draft already exists: ${outPath} (pass --force to overwrite)`);
    process.exit(1);
  }

  const commits = notes.collectCommits({ tag: 'HEAD', baseline: fromTag, runGit: git });
  const addedUpgradeNotes = notes.collectAddedUpgradeNotes({ tag: 'HEAD', baseline: fromTag, runGit: git });

  const toItem = (c) => {
    const clean = stripConventionalPrefix(c.subject).replace(/\s*\(#\d+\)\s*$/, '');
    const pr = extractPrNumber(c.subject);
    const entry = {
      zh: `TODO(请翻译为面向用户的中文说明): ${clean}`,
      en: clean,
    };
    if (pr) entry.pr = pr;
    return entry;
  };

  const draft = {
    version: tag,
    include_upgrade_notes: true,
    summary: {
      zh: '',
      en: '',
    },
    highlights: addedUpgradeNotes.map((n) => ({
      zh: n.zh.title || '',
      en: n.en.title || '',
    })),
    features: commits.filter((c) => c.kind === 'features').map(toItem),
    fixes: commits.filter((c) => c.kind === 'fixes').map(toItem),
    improvements: commits.filter((c) => c.kind === 'others').map(toItem),
  };

  fs.mkdirSync(outDir, { recursive: true });
  fs.writeFileSync(outPath, `${JSON.stringify(draft, null, 2)}\n`, 'utf8');
  console.log(`Generated draft: ${outPath}`);
  console.log(`Baseline: ${fromTag || '(initial)'}, commits: ${commits.length}, added upgrade notes: ${addedUpgradeNotes.length}`);
}

if (require.main === module) {
  main();
}

module.exports = { resolveDraftBaseline };
