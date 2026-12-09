const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const credits = require('./release_acknowledgements.cjs');

const LANG_ZH_START = '<!-- samwaf-lang:zh:start -->';
const LANG_ZH_END = '<!-- samwaf-lang:zh:end -->';
const LANG_EN_START = '<!-- samwaf-lang:en:start -->';
const LANG_EN_END = '<!-- samwaf-lang:en:end -->';

const DEFAULT_EXCLUDE_SUBJECT = [
  /^docs(?:\([^)]+\))?:/i,
  /^test(?:\([^)]+\))?:/i,
  /^merge pull request\b/i,
  /^merge branch\b/i,
];

function git(...args) {
  return execFileSync('git', args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
}

function isBetaTag(tag) {
  return /beta|alpha|rc/i.test(tag || '');
}

function formatDate(dateInput) {
  if (typeof dateInput === 'string' && /^\d{4}-\d{2}-\d{2}/.test(dateInput)) {
    return dateInput.slice(0, 10);
  }
  const d = dateInput ? new Date(dateInput) : new Date();
  if (Number.isNaN(d.getTime())) return new Date().toISOString().slice(0, 10);
  return d.toISOString().slice(0, 10);
}

/**
 * 轻量解析 wafupgradenotice/upgrade_notes.yaml 的结构化条目（零第三方依赖）。
 * 仅提取本脚本需要的 id / version / fresh_install / zh.title / en.title。
 */
function parseUpgradeNotesYaml(yamlText) {
  if (!yamlText) return [];
  const items = [];
  let current = null;
  let langBlock = '';
  const lines = yamlText.replace(/\r\n/g, '\n').split('\n');

  const unquote = (raw) => {
    const s = raw.trim();
    if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
      return s.slice(1, -1);
    }
    return s;
  };

  for (const line of lines) {
    if (/^\s*#/.test(line) || !line.trim()) continue;
    const idMatch = line.match(/^  - id:\s*(.+)$/);
    if (idMatch) {
      if (current) items.push(current);
      current = { id: unquote(idMatch[1]), version: '', fresh_install: false, zh: { title: '' }, en: { title: '' } };
      langBlock = '';
      continue;
    }
    if (!current) continue;

    const versionMatch = line.match(/^    version:\s*(.+)$/);
    if (versionMatch) {
      current.version = unquote(versionMatch[1]);
      langBlock = '';
      continue;
    }
    const freshMatch = line.match(/^    fresh_install:\s*(true|false)\s*$/i);
    if (freshMatch) {
      current.fresh_install = freshMatch[1].toLowerCase() === 'true';
      langBlock = '';
      continue;
    }
    if (/^    zh:\s*$/.test(line)) {
      langBlock = 'zh';
      continue;
    }
    if (/^    en:\s*$/.test(line)) {
      langBlock = 'en';
      continue;
    }
    if (/^    [a-z_]+:/i.test(line)) {
      langBlock = '';
      continue;
    }
    if (langBlock) {
      const titleMatch = line.match(/^      title:\s*(.+)$/);
      if (titleMatch) {
        current[langBlock].title = unquote(titleMatch[1]);
      }
    }
  }
  if (current) items.push(current);
  return items;
}

function readGitFile(ref, filePath, runGit = git) {
  try {
    return runGit('show', `${ref}:${filePath}`);
  } catch {
    return '';
  }
}

/**
 * 计算 baseline..tag 之间在 wafupgradenotice/upgrade_notes.yaml 中新增的条目。
 */
function collectAddedUpgradeNotes({ tag, baseline, runGit = git }) {
  const filePath = 'wafupgradenotice/upgrade_notes.yaml';
  const currentYaml = readGitFile(tag, filePath, runGit);
  if (!currentYaml) return [];
  const currentNotes = parseUpgradeNotesYaml(currentYaml).filter((n) => !n.fresh_install);
  if (!baseline) return currentNotes;
  const prevYaml = readGitFile(baseline, filePath, runGit);
  const prevIds = new Set(parseUpgradeNotesYaml(prevYaml).map((n) => n.id));
  return currentNotes.filter((n) => !prevIds.has(n.id));
}

/**
 * 收集 baseline..tag 的非合并提交，分类为 features / fixes / others。
 */
function collectCommits({ tag, baseline, runGit = git }) {
  const range = baseline ? `${baseline}..${tag}` : tag;
  const raw = runGit('log', '--no-merges', '--reverse', '--format=%h%x1f%s', range);
  if (!raw) return [];
  const list = [];
  for (const line of raw.split('\n')) {
    if (!line.trim()) continue;
    const [sha, ...rest] = line.split('\x1f');
    const subject = rest.join('\x1f').trim();
    if (!sha || !subject) continue;
    if (DEFAULT_EXCLUDE_SUBJECT.some((re) => re.test(subject))) continue;

    let kind = 'others';
    if (/^feat(?:\([^)]+\))?!?:/i.test(subject)) kind = 'features';
    else if (/^fix(?:\([^)]+\))?!?:/i.test(subject)) kind = 'fixes';

    list.push({ sha: sha.trim(), subject, kind });
  }
  return list;
}

function loadDraft(tag, repoRoot = process.cwd()) {
  const safeTag = String(tag || '').replace(/[^a-zA-Z0-9._-]/g, '');
  if (!safeTag) return null;
  const filePath = path.join(repoRoot, 'release_notes', `${safeTag}.json`);
  if (!fs.existsSync(filePath)) return null;
  const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8'));
  return parsed && typeof parsed === 'object' ? parsed : null;
}

function formatRefSuffix(item, repository) {
  const parts = [];
  if (item.pr) {
    parts.push(`PR [#${item.pr}](https://github.com/${repository}/pull/${item.pr})`);
  }
  if (Array.isArray(item.issues) && item.issues.length > 0) {
    const links = item.issues.map((n) => `[#${n}](https://github.com/${repository}/issues/${n})`).join(', ');
    parts.push(`Issue ${links}`);
  }
  return parts.length ? ` (${parts.join(', ')})` : '';
}

function renderCreditLines(people, repository) {
  if (!Array.isArray(people) || people.length === 0) return [];
  const link = (number, kind) => `[#${number}](https://github.com/${repository}/${kind}/${number})`;
  return people.map((person) => {
    const contributions = [];
    const issues = [...(person.issues || [])].sort((a, b) => a - b);
    const prs = [...(person.prs || [])].sort((a, b) => a - b);
    if (issues.length) contributions.push(`Issue: ${issues.map((n) => link(n, 'issues')).join(', ')}`);
    if (prs.length) contributions.push(`PR: ${prs.map((n) => link(n, 'pull')).join(', ')}`);
    return `- @${person.login} — ${contributions.join('; ')}`;
  });
}

function renderLangBlock({ lang, tag, beta, repository, draft, upgradeNotes, commits, people }) {
  const isZh = lang === 'zh';
  const lines = [];

  lines.push(isZh ? LANG_ZH_START : LANG_EN_START);
  lines.push(isZh ? '### 🇨🇳 中文更新说明' : '### 🌐 English Release Notes');
  lines.push('');

  if (beta) {
    lines.push(
      isZh
        ? '> ⚠️ 当前为 **测试版本（Beta）**，用于新功能尝鲜与问题提前验证；生产环境建议优先使用正式版。'
        : '> ⚠️ This is a **Beta (pre-release)** build for early testing and bug verification. Production environments should prefer stable releases.',
    );
  } else {
    lines.push(
      isZh
        ? '> ✅ 当前为 **正式版本（Stable）**，推荐生产环境使用。'
        : '> ✅ This is a **Stable** release recommended for production environments.',
    );
  }
  lines.push('');

  if (draft && draft.summary && draft.summary[lang]) {
    lines.push(draft.summary[lang].trim());
    lines.push('');
  }

  // 升级注意（来自草稿 highlights + 本版本新增 upgrade_notes.yaml）
  const highlightItems = [];
  if (draft && Array.isArray(draft.highlights)) {
    for (const h of draft.highlights) {
      const text = typeof h === 'string' ? h : (h && (h[lang] || h.zh || h.en));
      if (text) highlightItems.push(`- ${text.trim()}`);
    }
  }
  const includeUpgradeNotes = !draft || draft.include_upgrade_notes !== false;
  if (includeUpgradeNotes && Array.isArray(upgradeNotes) && upgradeNotes.length > 0) {
    for (const note of upgradeNotes) {
      const title = (note[lang] && note[lang].title) || note.zh.title || note.en.title;
      if (title) highlightItems.push(`- ${title.trim()}`);
    }
  }
  if (highlightItems.length > 0) {
    lines.push(isZh ? '#### ⚠️ 升级注意' : '#### ⚠️ Upgrade Notes');
    lines.push(...highlightItems);
    lines.push('');
  }

  // 主体更新清单：草稿优先，无草稿时自动用清洗后的 commits 兜底
  const renderDraftSection = (title, items) => {
    if (!Array.isArray(items) || items.length === 0) return;
    const sectionLines = [];
    for (const item of items) {
      const text = typeof item === 'string' ? item : (item && (item[lang] || item.en || item.zh));
      if (!text) continue;
      const suffix = typeof item === 'object' ? formatRefSuffix(item, repository) : '';
      sectionLines.push(`- ${text.trim()}${suffix}`);
    }
    if (sectionLines.length > 0) {
      lines.push(title);
      lines.push(...sectionLines);
      lines.push('');
    }
  };

  if (draft) {
    renderDraftSection(isZh ? '#### ✨ 新增功能' : '#### ✨ New Features', draft.features);
    renderDraftSection(isZh ? '#### 🐛 问题修复' : '#### 🐛 Bug Fixes', draft.fixes);
    renderDraftSection(isZh ? '#### 🔧 优化与改进' : '#### 🔧 Improvements', draft.improvements);
  } else {
    const feats = commits.filter((c) => c.kind === 'features');
    const fixes = commits.filter((c) => c.kind === 'fixes');
    const others = commits.filter((c) => c.kind === 'others');
    const fmtCommit = (c) => `- \`${c.sha}\` ${c.subject}`;

    if (isZh && (feats.length || fixes.length || others.length)) {
      lines.push('> ℹ️ 本版本由 CI 自动汇总提交记录，详细中文说明请参阅[在线更新文档](https://doc.samwaf.com/quickstart/Update.html)。');
      lines.push('');
    }
    if (feats.length) {
      lines.push(isZh ? '#### ✨ 新增功能' : '#### ✨ New Features');
      lines.push(...feats.map(fmtCommit));
      lines.push('');
    }
    if (fixes.length) {
      lines.push(isZh ? '#### 🐛 问题修复' : '#### 🐛 Bug Fixes');
      lines.push(...fixes.map(fmtCommit));
      lines.push('');
    }
    if (others.length) {
      lines.push(isZh ? '#### 🔧 其他变更' : '#### 🔧 Other Changes');
      lines.push(...others.map(fmtCommit));
      lines.push('');
    }
  }

  // 致谢
  const creditLines = renderCreditLines(people, repository);
  if (creditLines.length > 0) {
    lines.push(isZh ? '#### 🙏 致谢' : '#### 🙏 Acknowledgements');
    lines.push(
      isZh
        ? '感谢以下朋友为本版本报告问题、提出建议或贡献代码（按账号排序）：'
        : 'Thanks for reporting issues, suggesting improvements, and contributing code to this release:',
    );
    lines.push(...creditLines);
    lines.push('');
  }

  // 帮助与支持
  lines.push(isZh ? '#### 📮 帮助与支持' : '#### 📮 Support & Contact');
  if (isZh) {
    lines.push('- **升级说明**：[在线更新文档](https://doc.samwaf.com/quickstart/Update.html)');
    lines.push('- **微信公众号**：SamWaf开源防火墙 ｜ **邮箱**：samwafgo@gmail.com');
  } else {
    lines.push('- **Changelog & Upgrade Guide**：[Online Documentation](https://doc.samwaf.com/en/quickstart/Update.html)');
    lines.push('- **Email**：samwafgo@gmail.com');
  }

  lines.push(isZh ? LANG_ZH_END : LANG_EN_END);
  return lines.join('\n');
}

function renderReleaseBody({
  tag,
  date,
  owner = 'samwafgo',
  repo = 'SamWaf',
  baseline = '',
  draft = null,
  upgradeNotes = [],
  commits = [],
  people = [],
}) {
  const repository = `${owner}/${repo}`;
  const beta = isBetaTag(tag);
  const dateStr = formatDate(date);
  const navParts = [
    '[中文说明](#-中文更新说明)',
    '[English Release Notes](#-english-release-notes)',
  ];
  if (baseline) {
    navParts.push(`[完整代码对比 / Full Changelog](https://github.com/${repository}/compare/${baseline}...${tag})`);
  }

  const zhBlock = renderLangBlock({ lang: 'zh', tag, beta, repository, draft, upgradeNotes, commits, people });
  const enBlock = renderLangBlock({ lang: 'en', tag, beta, repository, draft, upgradeNotes, commits, people });

  const sections = [
    `## SamWaf ${tag} (${dateStr})`,
    '',
    `> 🌐 ${navParts.join(' · ')}`,
    '',
    zhBlock,
    '',
    '---',
    '',
    enBlock,
  ];

  if (Array.isArray(commits) && commits.length > 0) {
    sections.push(
      '',
      '<details>',
      `<summary>🔧 完整提交记录 / Full Commit List (${commits.length} commits)</summary>`,
      '',
      ...commits.map((c) => `- \`${c.sha}\` ${c.subject}`),
      '',
      '</details>',
    );
  }

  return `${sections.join('\n').trimEnd()}\n`;
}

async function updateRelease(options) {
  const {
    github,
    core = { info() {}, warning() {} },
    owner,
    repo,
    tag,
    exclude = [],
    repoRoot = process.cwd(),
    runGit = git,
    date,
  } = options;

  const baseline = options.from === undefined ? credits.previousTag(tag, runGit) : options.from;
  const draft = options.draft === undefined ? loadDraft(tag, repoRoot) : options.draft;
  const upgradeNotes = options.upgradeNotes === undefined ? collectAddedUpgradeNotes({ tag, baseline, runGit }) : options.upgradeNotes;
  const commits = options.commits === undefined ? collectCommits({ tag, baseline, runGit }) : options.commits;

  let people = [];
  try {
    const res = await credits.collect({ github, core, owner, repo, tag, from: baseline, exclude, runGit });
    people = res.people || [];
  } catch (err) {
    core.warning(`Release notes: failed to collect acknowledgements (${err.message}); continuing without credits`);
  }

  const body = renderReleaseBody({
    tag,
    date,
    owner,
    repo,
    baseline,
    draft,
    upgradeNotes,
    commits,
    people,
  });

  const { data: release } = await github.rest.repos.getReleaseByTag({ owner, repo, tag });
  const previous = release.body || '';
  if (body !== previous) {
    await github.rest.repos.updateRelease({ owner, repo, release_id: release.id, body });
    core.info(`Release notes updated for ${tag} (mode=${draft ? 'draft' : 'fallback'}, commits=${commits.length}, people=${people.length})`);
  } else {
    core.info(`Release notes already up to date for ${tag}`);
  }
  return { body, baseline, draft, commits, people };
}

function runCli(argv) {
  const args = argv.slice(2);
  if (args[0] !== 'render') {
    console.error('Usage: node .github/scripts/release_notes.cjs render --tag <vX.Y.Z> [--from <prevTag>] [--out <file>]');
    process.exit(1);
  }
  const getArg = (name) => {
    const idx = args.indexOf(name);
    return idx >= 0 && idx + 1 < args.length ? args[idx + 1] : '';
  };
  const tag = getArg('--tag');
  if (!tag) {
    console.error('Missing --tag');
    process.exit(1);
  }
  const fromArg = getArg('--from');
  const outPath = getArg('--out');
  const refArg = getArg('--ref');
  let gitRef = refArg || tag;
  if (!refArg) {
    try {
      git('rev-parse', '--verify', '--quiet', `${tag}^{commit}`);
    } catch {
      gitRef = 'HEAD';
    }
  }
  const baseline = fromArg || credits.previousTag(gitRef === 'HEAD' ? 'HEAD' : tag, git);
  const draft = loadDraft(tag, process.cwd());
  const upgradeNotes = collectAddedUpgradeNotes({ tag: gitRef, baseline, runGit: git });
  const commits = collectCommits({ tag: gitRef, baseline, runGit: git });
  const body = renderReleaseBody({ tag, baseline, draft, upgradeNotes, commits, people: [] });

  if (outPath) {
    fs.writeFileSync(outPath, body, 'utf8');
    console.log(`Written release notes to ${outPath}`);
  } else {
    process.stdout.write(body);
  }
}

if (require.main === module) {
  runCli(process.argv);
}

module.exports = {
  LANG_ZH_START,
  LANG_ZH_END,
  LANG_EN_START,
  LANG_EN_END,
  isBetaTag,
  parseUpgradeNotesYaml,
  collectAddedUpgradeNotes,
  collectCommits,
  loadDraft,
  renderReleaseBody,
  updateRelease,
};
