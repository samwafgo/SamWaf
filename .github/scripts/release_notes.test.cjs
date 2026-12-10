const assert = require('node:assert/strict');
const test = require('node:test');
const fs = require('node:fs');
const path = require('node:path');
const notes = require('./release_notes.cjs');
const draftGen = require('./gen_release_notes_draft.cjs');

const core = { info() {}, warning() {} };

test('parseUpgradeNotesYaml parses real upgrade_notes.yaml entries', () => {
  const realYaml = fs.readFileSync(
    path.join(__dirname, '..', '..', 'wafupgradenotice', 'upgrade_notes.yaml'),
    'utf8',
  );
  const parsed = notes.parseUpgradeNotesYaml(realYaml);
  assert.ok(parsed.length > 0, 'should parse entries from upgrade_notes.yaml');
  const sample = parsed.find((n) => n.id === 'v1_3_26_rule_allow_field');
  assert.ok(sample, 'should find known entry v1_3_26_rule_allow_field');
  assert.equal(sample.version, 'v1.3.25');
  assert.ok(sample.zh.title.includes('SQLi'));
  assert.ok(sample.en.title.includes('RF.AllowField'));
});

test('collectCommits filters merge/docs/test commits and classifies feat/fix', () => {
  const logOutput = [
    'e62b367\x1ffeat(notify): support ServerChan Max (scx-) SendKey routing',
    '39c6945\x1ffix: add actionable Redis startup failure hints',
    '2570e90\x1fMerge pull request #1117 from samwafgo/fix_rule_check',
    '1111111\x1fMerge branch main into feat_x',
    '2222222\x1fdocs: update readme',
    '3333333\x1ftest: add unit tests',
    '4444444\x1fperf: reduce allocations in hot path',
  ].join('\n');

  const commits = notes.collectCommits({
    tag: 'v1.3.25-beta.15',
    baseline: 'v1.3.25-beta.14',
    runGit: () => logOutput,
  });

  assert.equal(commits.length, 3);
  assert.deepEqual(
    commits.map((c) => [c.sha, c.kind]),
    [
      ['e62b367', 'features'],
      ['39c6945', 'fixes'],
      ['4444444', 'others'],
    ],
  );
});

test('renderReleaseBody with draft embeds zh/en language markers, credits, and collapsible commits', () => {
  const body = notes.renderReleaseBody({
    tag: 'v1.3.25-beta.15',
    date: '2026-12-08T03:45:18Z',
    owner: 'samwafgo',
    repo: 'SamWaf',
    baseline: 'v1.3.25-beta.14',
    draft: {
      summary: { zh: '中文概要', en: 'English summary' },
      features: [{ zh: '**通知渠道**：支持 Server酱 Max', en: '**Notifications**: Support ServerChan Max', pr: 1118 }],
      fixes: [{ zh: '**路由**：支持非标端口', en: '**Routing**: Support non-standard ports', pr: 1121, issues: [1110] }],
    },
    upgradeNotes: [],
    commits: [
      { sha: 'e62b367', subject: 'feat(notify): support ServerChan Max', kind: 'features' },
      { sha: '66dea5d', subject: 'fix: match domain support non-standard ports', kind: 'fixes' },
    ],
    people: [
      { login: 'easychen', issues: new Set(), prs: new Set([1118]) },
      { login: 'wxf26054', issues: new Set([1110]), prs: new Set() },
    ],
  });

  assert.match(body, /## SamWaf v1\.3\.25-beta\.15 \(2026-12-08\)/);
  assert.match(body, /compare\/v1\.3\.25-beta\.14\.\.\.v1\.3\.25-beta\.15/);

  const zhStart = body.indexOf(notes.LANG_ZH_START);
  const zhEnd = body.indexOf(notes.LANG_ZH_END);
  const enStart = body.indexOf(notes.LANG_EN_START);
  const enEnd = body.indexOf(notes.LANG_EN_END);

  assert.ok(zhStart >= 0 && zhEnd > zhStart, 'zh markers must be well-formed');
  assert.ok(enStart > zhEnd && enEnd > enStart, 'en markers must follow zh markers');

  const zhSection = body.slice(zhStart, zhEnd);
  const enSection = body.slice(enStart, enEnd);

  assert.match(zhSection, /测试版本（Beta）/);
  assert.match(zhSection, /中文概要/);
  assert.match(zhSection, /支持 Server酱 Max/);
  assert.match(zhSection, /@easychen/);
  assert.doesNotMatch(zhSection, /English summary/);

  assert.match(enSection, /Beta \(pre-release\)/);
  assert.match(enSection, /English summary/);
  assert.match(enSection, /Support ServerChan Max/);
  assert.match(enSection, /@wxf26054/);
  assert.doesNotMatch(enSection, /中文概要/);

  assert.match(body, /<details>/);
  assert.match(body, /Full Commit List \(2 commits\)/);
});

test('renderReleaseBody without draft falls back cleanly to upgrade notes and commits', () => {
  const body = notes.renderReleaseBody({
    tag: 'v1.3.26',
    date: '2026-12-15',
    baseline: 'v1.3.25',
    draft: null,
    upgradeNotes: [
      { id: 'n1', version: 'v1.3.26', zh: { title: '新增配置备份功能' }, en: { title: 'Added Config Backup' } },
    ],
    commits: [{ sha: 'abc1234', subject: 'fix: resolve edge case', kind: 'fixes' }],
    people: [],
  });

  assert.match(body, /正式版本（Stable）/);
  assert.match(body, /Stable/);
  assert.match(body, /新增配置备份功能/);
  assert.match(body, /Added Config Backup/);
  assert.match(body, /由 CI 自动汇总提交记录/);
  assert.match(body, /`abc1234` fix: resolve edge case/);
});

test('updateRelease is idempotent and continues if acknowledgements API fails', async () => {
  let savedBody = '';
  let updateCalls = 0;
  const warnings = [];
  const github = {
    rest: {
      issues: {
        async get() {
          throw Object.assign(new Error('API rate limit'), { status: 403 });
        },
      },
      pulls: { async get() { return { data: {} }; } },
      repos: {
        async getReleaseByTag() {
          return { data: { id: 42, body: savedBody } };
        },
        async updateRelease({ body }) {
          updateCalls++;
          savedBody = body;
        },
      },
    },
  };

  const opts = {
    github,
    core: { info() {}, warning(m) { warnings.push(m); } },
    owner: 'samwafgo',
    repo: 'SamWaf',
    tag: 'v1.3.25-beta.15',
    from: 'v1.3.25-beta.14',
    date: '2026-12-08',
    draft: { features: [{ zh: '新特性', en: 'New feature' }] },
    upgradeNotes: [],
    commits: [{ sha: 'e62b367', subject: 'feat: something', kind: 'features' }],
    runGit: () => 'feat: something (#999)',
  };

  await notes.updateRelease(opts);
  assert.equal(updateCalls, 1);
  assert.ok(warnings.some((w) => w.includes('continuing without credits')));
  assert.match(savedBody, /新特性/);
  assert.match(savedBody, /New feature/);

  // 再次运行应幂等，不触发二次更新
  await notes.updateRelease(opts);
  assert.equal(updateCalls, 1);
});

test('resolveDraftBaseline spans betas for stable target tag and follows previous tag for beta target', () => {
  const calls = [];
  const fakeGit = (...args) => {
    calls.push(args);
    return args.includes('*-*') ? 'v1.3.24' : 'v1.3.25-beta.15';
  };
  assert.equal(draftGen.resolveDraftBaseline('v1.3.25', fakeGit), 'v1.3.24');
  assert.ok(calls[0].includes('*-*'), 'stable target must exclude prerelease tags');
  assert.equal(draftGen.resolveDraftBaseline('v1.3.25-beta.16', fakeGit), 'v1.3.25-beta.15');
  assert.ok(!calls[1].includes('*-*'), 'beta target must include prerelease tags');
});
