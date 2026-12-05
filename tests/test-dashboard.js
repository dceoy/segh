#!/usr/bin/env node
"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");

const {buildSummary} = require("../scripts/build-dashboard-summary.js");
const publish = require("../scripts/publish-dashboard.js");

const TARGET = {
  id: 7,
  full_name: "example/repo",
  visibility: "private",
  default_branch: "main",
  commit_sha: "a".repeat(40),
};
const SCANNER_NAMES = [
  "scorecard",
  "zizmor",
  "actionlint",
  "shellcheck",
  "checkov",
  "trivy-vulnerability",
  "trivy-secret",
  "trivy-misconfiguration",
  "dep-scan",
];

function tempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "segh-dashboard-"));
}

function writeJson(file, value) {
  fs.mkdirSync(path.dirname(file), {recursive: true});
  fs.writeFileSync(file, `${JSON.stringify(value)}\n`);
}

function scannerFixture(dir) {
  writeJson(path.join(dir, "target.json"), {
    repository_id: TARGET.id,
    repository: TARGET.full_name,
    commit_sha: TARGET.commit_sha,
  });
  writeJson(path.join(dir, "scorecard.json"), {checks: [{name: "Pinned-Dependencies", score: 1}]});
  writeJson(path.join(dir, "zizmor.json"), []);
  fs.writeFileSync(path.join(dir, "actionlint.jsonl"), "");
  writeJson(path.join(dir, "shellcheck.json"), []);
  fs.writeFileSync(path.join(dir, "shellcheck-status.txt"), "0\n");
  writeJson(path.join(dir, "trivy.json"), {SchemaVersion: 2, Trivy: {}, Results: []});
}

function successEnv(overrides = {}) {
  return {
    CHECKOUT_OUTCOME: "success",
    TOOLS_OUTCOME: "success",
    VERSIONS_OUTCOME: "success",
    PREFLIGHT_OUTCOME: "success",
    SCORECARD_OUTCOME: "success",
    ZIZMOR_OUTCOME: "success",
    ACTIONLINT_OUTCOME: "success",
    SHELLCHECK_OUTCOME: "success",
    TRIVY_OUTCOME: "success",
    ...overrides,
  };
}

function summary(target = TARGET, status = "findings") {
  const scanners = SCANNER_NAMES.map((name) => ({name, status: "pass", findings: 0}));
  if (status === "findings") scanners[1] = {name: "zizmor", status: "findings", findings: 1, category: "actions"};
  else if (status === "incomplete") scanners.forEach((scanner) => { scanner.status = "skipped"; });
  else if (status === "error") scanners[0].status = "error";
  return {
    repository: {id: target.id, full_name: target.full_name, commit_sha: target.commit_sha},
    overall_status: status,
    scanners,
    evidence_artifact: `repository-scan-${target.id}`,
  };
}

function writeInputs(root, targets, summaries) {
  writeJson(path.join(root, "matrix.json"), {include: targets});
  for (const [id, value] of summaries) {
    const file = path.join(root, "summaries", `repository-summary-${id}`, "summary.json");
    if (typeof value === "string") {
      fs.mkdirSync(path.dirname(file), {recursive: true});
      fs.writeFileSync(file, value);
    } else {
      writeJson(file, value);
    }
  }
}

function managedIssue(number, id, name, state = "open", labels = []) {
  return {
    number,
    title: `[Security dashboard] ${name}`,
    body: `<!-- segh-dashboard: v1 -->\n<!-- segh-repository-id: ${id} -->\nold\n`,
    state,
    labels: labels.map((label) => ({name: label})),
  };
}

function mockGitHub(existing = [], {ambiguousCreate = false, failUpdateFor = null} = {}) {
  const calls = {creates: [], updates: []};
  let failCreate = ambiguousCreate;
  return {
    calls,
    issues: existing,
    paginate: async () => existing,
    rest: {
      issues: {
        listForRepo: async () => ({data: existing}),
        create: async (params) => {
          calls.creates.push(params);
          const issue = {number: 90 + existing.length, ...params, state: "open", labels: params.labels};
          existing.push(issue);
          if (failCreate) {
            failCreate = false;
            const error = new Error("ambiguous create failure");
            error.status = 502;
            throw error;
          }
          return {data: issue};
        },
        update: async (params) => {
          calls.updates.push(params);
          if (params.issue_number === failUpdateFor) throw new Error("definitive update failure");
          const issue = existing.find((candidate) => candidate.number === params.issue_number);
          if (issue) Object.assign(issue, params);
          return {data: params};
        },
      },
    },
  };
}

async function runPublisher(root, github, runId = 123) {
  return publish({
    github,
    core: {info() {}, warning() {}},
    context: {repo: {owner: "control", repo: "private"}, runId},
    planPath: path.join(root, "matrix.json"),
    summariesPath: path.join(root, "summaries"),
    repositoryPrivate: "true",
  });
}

test("summary keeps only current-state dashboard data", () => {
  const dir = tempDir();
  try {
    scannerFixture(dir);
    const clean = buildSummary({resultsDir: dir, env: successEnv()});
    assert.deepEqual(Object.keys(clean).sort(), ["evidence_artifact", "overall_status", "repository", "scanners"]);
    assert.deepEqual(Object.keys(clean.repository).sort(), ["commit_sha", "full_name", "id"]);
    assert.deepEqual(clean.scanners.find((scanner) => scanner.name === "scorecard"), {
      name: "scorecard", status: "pass", findings: 0,
    });

    writeJson(path.join(dir, "zizmor.json"), [{rule: "unpinned-uses"}]);
    const findings = buildSummary({resultsDir: dir, env: successEnv({ZIZMOR_OUTCOME: "failure"})});
    assert.equal(findings.overall_status, "findings");
    assert.deepEqual(findings.scanners.find((scanner) => scanner.name === "zizmor"), {
      name: "zizmor", status: "findings", findings: 1, category: "actions",
    });
  } finally {
    fs.rmSync(dir, {recursive: true, force: true});
  }
});

test("actionlint JSONL evidence counts one finding per line", () => {
  const dir = tempDir();
  try {
    scannerFixture(dir);
    const finding = (line) => JSON.stringify({message: "bad", filepath: ".github/workflows/ci.yml", line, kind: "syntax-check"});
    for (const [lines, count] of [[[finding(1)], 1], [[finding(1), finding(2)], 2]]) {
      fs.writeFileSync(path.join(dir, "actionlint.jsonl"), `${lines.join("\n")}\n`);
      const built = buildSummary({resultsDir: dir, env: successEnv({ACTIONLINT_OUTCOME: "failure"})});
      assert.equal(built.overall_status, "findings");
      assert.deepEqual(built.scanners.find((scanner) => scanner.name === "actionlint"), {
        name: "actionlint", status: "findings", findings: count, category: "actions",
      });
    }
  } finally {
    fs.rmSync(dir, {recursive: true, force: true});
  }
});

test("combined Trivy evidence separates vulnerability, secret, and misconfiguration findings", () => {
  const dir = tempDir();
  try {
    scannerFixture(dir);
    writeJson(path.join(dir, "trivy.json"), {
      SchemaVersion: 2,
      Results: [{
        Vulnerabilities: [{VulnerabilityID: "CVE-fixture"}],
        Misconfigurations: [{ID: "AVD-fixture"}],
      }],
    });
    const summary = buildSummary({resultsDir: dir, env: successEnv({TRIVY_OUTCOME: "failure"})});
    assert.equal(summary.overall_status, "findings");
    assert.deepEqual(summary.scanners.filter((s) => s.name.startsWith("trivy-")), [
      {name: "trivy-vulnerability", status: "findings", findings: 1, category: "vulnerability"},
      {name: "trivy-secret", status: "pass", findings: 0},
      {name: "trivy-misconfiguration", status: "findings", findings: 1, category: "misconfiguration"},
    ]);
    const cases = [
      {Results: [{Misconfigurations: "not an array"}]},
      {Results: "invalid", SchemaVersion: 2},
      {Results: [{Secrets: [{RuleID: "secret"}]}]},
    ];
    for (const evidence of cases) {
      writeJson(path.join(dir, "trivy.json"), evidence);
      const error = buildSummary({resultsDir: dir, env: successEnv()});
      assert.equal(error.overall_status, "error");
      assert.ok(error.scanners.filter((s) => s.name.startsWith("trivy-")).every((s) => s.status === "error"));
    }
  } finally {
    fs.rmSync(dir, {recursive: true, force: true});
  }
});

test("optional dep-scan classifies native VDR results and fails closed", () => {
  const dir = tempDir();
  try {
    scannerFixture(dir);
    const selected = (overrides = {}) => buildSummary({
      resultsDir: dir,
      env: successEnv({DEPSCAN_ENABLED: "true", DEPSCAN_OUTCOME: "success", ...overrides}),
    }).scanners.find((scanner) => scanner.name === "dep-scan");
    assert.deepEqual(selected({DEPSCAN_ENABLED: "false"}), {name: "dep-scan", status: "skipped", findings: 0});
    assert.equal(selected({DEPSCAN_OUTCOME: "failure"}).status, "error");
    assert.equal(selected({DEPSCAN_OUTCOME: "skipped"}).status, "error");
    assert.equal(selected({DEPSCAN_OUTCOME: "skipped", PREFLIGHT_OUTCOME: "failure"}).status, "skipped");
    assert.equal(selected().status, "error");

    const bom = {bomFormat: "CycloneDX", specVersion: "1.6", components: [{name: "dependency", version: "1.0"}]};
    writeJson(path.join(dir, "dep-scan-input.cdx.json"), bom);
    writeJson(path.join(dir, "dep-scan", "input.vdr.json"), {bomFormat: "CycloneDX", vulnerabilities: []});
    assert.deepEqual(selected(), {name: "dep-scan", status: "pass", findings: 0});
    writeJson(path.join(dir, "dep-scan", "input.vdr.json"), {
      bomFormat: "CycloneDX", vulnerabilities: [{id: "CVE-fixture"}],
    });
    assert.deepEqual(selected(), {name: "dep-scan", status: "findings", findings: 1, category: "vulnerability"});
    assert.equal(buildSummary({
      resultsDir: dir, env: successEnv({DEPSCAN_ENABLED: "true", DEPSCAN_OUTCOME: "success"}),
    }).overall_status, "findings");

    writeJson(path.join(dir, "dep-scan", "input.vdr.json"), {bomFormat: "CycloneDX", vulnerabilities: "malformed"});
    assert.equal(selected().status, "error");
    fs.rmSync(path.join(dir, "dep-scan", "input.vdr.json"));
    assert.equal(selected().status, "error");
    fs.writeFileSync(path.join(dir, "dep-scan-skipped.txt"), "no-dependencies\n");
    assert.deepEqual(selected(), {name: "dep-scan", status: "skipped", findings: 0});
    fs.writeFileSync(path.join(dir, "dep-scan-skipped.txt"), "unexpected\n");
    assert.equal(selected().status, "error");
  } finally {
    fs.rmSync(dir, {recursive: true, force: true});
  }
});

test("opt-in dep-scan preflight rejection preserves an incomplete dashboard", async () => {
  const dir = tempDir();
  try {
    scannerFixture(dir);
    const incomplete = buildSummary({resultsDir: dir, env: successEnv({
      DEPSCAN_ENABLED: "true",
      DEPSCAN_OUTCOME: "skipped",
      PREFLIGHT_OUTCOME: "failure",
      SCORECARD_OUTCOME: "skipped",
      ZIZMOR_OUTCOME: "skipped",
      ACTIONLINT_OUTCOME: "skipped",
      SHELLCHECK_OUTCOME: "skipped",
      CHECKOV_OUTCOME: "skipped",
      TRIVY_OUTCOME: "skipped",
    })});
    assert.equal(incomplete.overall_status, "incomplete");
    assert.ok(incomplete.scanners.every((scanner) => scanner.status === "skipped"));
    writeInputs(dir, [TARGET], [[TARGET.id, incomplete]]);
    const github = mockGitHub();
    assert.deepEqual(await runPublisher(dir, github), [
      {repository_id: TARGET.id, status: "incomplete", action: "created"},
    ]);
    assert.ok(github.calls.creates[0].labels.includes("scan:incomplete"));
  } finally {
    fs.rmSync(dir, {recursive: true, force: true});
  }
});

test("summary fails closed on incomplete or invalid scanner evidence", () => {
  const dir = tempDir();
  try {
    scannerFixture(dir);
    assert.equal(buildSummary({resultsDir: dir, env: successEnv({PREFLIGHT_OUTCOME: "failure"})}).overall_status, "incomplete");
    assert.equal(buildSummary({resultsDir: dir, env: successEnv({SCORECARD_OUTCOME: "failure"})}).overall_status, "error");

    fs.rmSync(path.join(dir, "scorecard.json"));
    assert.equal(buildSummary({resultsDir: dir, env: successEnv()}).overall_status, "error");

    writeJson(path.join(dir, "scorecard.json"), {checks: []});
    assert.equal(buildSummary({resultsDir: dir, env: successEnv()}).overall_status, "error");

    for (const checks of [[{}], [{name: " ", score: 1}], [{Name: "Pinned-Dependencies", Score: "1"}], [null]]) {
      writeJson(path.join(dir, "scorecard.json"), {checks});
      const summary = buildSummary({resultsDir: dir, env: successEnv()});
      assert.equal(summary.scanners.find((scanner) => scanner.name === "scorecard").status, "error");
      assert.equal(summary.overall_status, "error");
    }
  } finally {
    fs.rmSync(dir, {recursive: true, force: true});
  }
});

test("Checkov native summaries map to pass, findings, or fail-closed errors", () => {
  const report = ({failed = 0, skipped = 0, parsingErrors = 0} = {}) =>
    ({check_type: "terraform", summary: {passed: 0, failed, skipped, parsing_errors: parsingErrors}});
  // [case, checkov.json, native exit status, step outcome, expected scanner row]
  const cases = [
    // Also what a malformed serverless.yml yields: a documented residual risk.
    ["bare no-IaC summary", {summary: report().summary}, 0, "success", {status: "pass", findings: 0}],
    ["literal empty report list", [], 0, "success", {status: "error", findings: 0}],
    ["malformed evidence", null, 2, "failure", {status: "error", findings: 0}],
    ["policy violations", [report({failed: 2}), report({failed: 1})], 1, "failure",
      {status: "findings", findings: 3, category: "misconfiguration"}],
    ["target inline skip suppression", [report({skipped: 2})], 0, "success", {status: "error", findings: 0}],
    ["parsing errors", report({parsingErrors: 1}), 1, "failure", {status: "error", findings: 0}],
    ["runtime failure", report(), 2, "failure", {status: "error", findings: 0}],
  ];
  const dir = tempDir();
  try {
    scannerFixture(dir);
    for (const [name, evidence, status, outcome, expected] of cases) {
      writeJson(path.join(dir, "checkov.json"), evidence);
      fs.writeFileSync(path.join(dir, "checkov-status.txt"), `${status}\n`);
      const summary = buildSummary({resultsDir: dir, env: successEnv({CHECKOV_OUTCOME: outcome})});
      assert.deepEqual(summary.scanners.find((scanner) => scanner.name === "checkov"), {name: "checkov", ...expected}, name);
      assert.equal(summary.overall_status, expected.status, name);
    }
  } finally {
    fs.rmSync(dir, {recursive: true, force: true});
  }
});

test("publisher keeps one issue across rename, close, and reopen", async () => {
  const root = tempDir();
  try {
    const renamed = {...TARGET, full_name: "example/renamed"};
    writeInputs(root, [renamed], [[renamed.id, summary(renamed, "pass")]]);
    const github = mockGitHub([
      managedIssue(3, renamed.id, TARGET.full_name, "open", ["scan:findings", "scan:retired", "owner:security"]),
    ]);

    await runPublisher(root, github);
    assert.equal(github.calls.creates.length, 0);
    assert.equal(github.calls.updates.at(-1).issue_number, 3);
    assert.equal(github.calls.updates.at(-1).state, "closed");
    assert.equal(github.calls.updates.at(-1).title, "[Security dashboard] example/renamed");
    assert.deepEqual(github.calls.updates.at(-1).labels, ["owner:security", "scan:pass"]);

    writeInputs(root, [renamed], [[renamed.id, summary(renamed, "findings")]]);
    await runPublisher(root, github, 124);
    assert.equal(github.calls.updates.at(-1).issue_number, 3);
    assert.equal(github.calls.updates.at(-1).state, "open");
    assert.deepEqual(github.calls.updates.at(-1).labels, ["finding:actions", "owner:security", "scan:findings"]);
  } finally {
    fs.rmSync(root, {recursive: true, force: true});
  }
});

test("publisher recovers an ambiguous create without duplicating the issue", async () => {
  const root = tempDir();
  try {
    writeInputs(root, [TARGET], [[TARGET.id, summary()]]);
    const github = mockGitHub([], {ambiguousCreate: true});
    const results = await runPublisher(root, github);
    assert.deepEqual(results, [{repository_id: TARGET.id, status: "findings", action: "created"}]);
    assert.equal(github.calls.creates.length, 1);
    assert.equal(github.calls.creates[0].request.retries, 0);
    assert.equal(github.issues.length, 1);
  } finally {
    fs.rmSync(root, {recursive: true, force: true});
  }
});

test("publisher fails closed for missing, malformed, or mismatched summaries", async () => {
  for (const value of [
    undefined,
    "{not-json",
    summary({...TARGET, full_name: "example/wrong"}),
    (() => {
      const value = summary();
      delete value.evidence_artifact;
      return value;
    })(),
    {...summary(), evidence_artifact: "repository-scan-999"},
    (() => {
      const value = summary(TARGET, "pass");
      value.scanners.pop();
      return value;
    })(),
    (() => {
      const value = summary(TARGET, "pass");
      value.scanners[value.scanners.length - 1] = {...value.scanners[0]};
      return value;
    })(),
    (() => {
      const value = summary();
      value.scanners[0] = {name: "scorecard", status: "findings", findings: 1, category: "secret"};
      return value;
    })(),
    (() => {
      const value = summary();
      value.scanners[1].category = "secret";
      return value;
    })(),
    (() => {
      const value = summary(TARGET, "pass");
      value.scanners[1].category = "actions";
      return value;
    })(),
    {...summary(TARGET, "pass"), scanners: [{name: "zizmor", status: "pass", findings: 1}]},
    {...summary(), scanners: [{name: "zizmor", status: "findings", findings: 0, category: "actions"}]},
    {...summary(TARGET, "pass"), scanners: [{name: "zizmor", status: "findings", findings: 1, category: "actions"}]},
    {...summary(TARGET, "pass"), scanners: [{name: "zizmor", status: "error", findings: 0}]},
    {...summary(TARGET, "findings"), scanners: [{name: "zizmor", status: "pass", findings: 0}]},
  ]) {
    const root = tempDir();
    try {
      writeInputs(root, [TARGET], value === undefined ? [] : [[TARGET.id, value]]);
      const github = mockGitHub();
      const results = await runPublisher(root, github);
      assert.deepEqual(results, [{repository_id: TARGET.id, status: "error", action: "created"}]);
      assert.equal(github.calls.creates[0].labels[0], "scan:error");
      assert.match(github.calls.creates[0].body, /did not produce a valid normalized summary/);
    } finally {
      fs.rmSync(root, {recursive: true, force: true});
    }
  }
});

test("publisher rejects duplicate managed issues and continues other repositories", async () => {
  const root = tempDir();
  try {
    const other = {...TARGET, id: 8, full_name: "example/other", commit_sha: "b".repeat(40)};
    writeInputs(root, [TARGET, other], [[TARGET.id, summary()], [other.id, summary(other)]]);
    const github = mockGitHub([
      managedIssue(3, TARGET.id, TARGET.full_name),
      managedIssue(4, TARGET.id, TARGET.full_name),
    ]);

    await assert.rejects(() => runPublisher(root, github), /failed for repository ids: 7/);
    assert.equal(github.calls.creates.length, 1);
    assert.equal(github.calls.creates[0].title, "[Security dashboard] example/other");
  } finally {
    fs.rmSync(root, {recursive: true, force: true});
  }
});

test("publisher continues after a write failure then fails the job", async () => {
  const root = tempDir();
  try {
    const other = {...TARGET, id: 8, full_name: "example/other", commit_sha: "b".repeat(40)};
    writeInputs(root, [TARGET, other], [[TARGET.id, summary()], [other.id, summary(other)]]);
    const github = mockGitHub([managedIssue(3, TARGET.id, TARGET.full_name)], {failUpdateFor: 3});

    await assert.rejects(() => runPublisher(root, github), /failed for repository ids: 7/);
    assert.equal(github.calls.updates.length, 1);
    assert.equal(github.calls.creates.length, 1);
    assert.equal(github.calls.creates[0].title, "[Security dashboard] example/other");
  } finally {
    fs.rmSync(root, {recursive: true, force: true});
  }
});

test("publisher refuses public control repositories", async () => {
  await assert.rejects(() => publish({repositoryPrivate: "false"}), /private control repository/);
});
