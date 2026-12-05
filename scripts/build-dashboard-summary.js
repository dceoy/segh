#!/usr/bin/env node
"use strict";

// Normalize native scanner evidence into a bounded dashboard summary.
// Missing, unreadable, or malformed evidence is always a scanner error.

const fs = require("node:fs");
const path = require("node:path");

const read = (dir, file) => fs.readFileSync(path.join(dir, file), "utf8");
const readJson = (dir, file) => JSON.parse(read(dir, file));
const sum = (values) => values.reduce((total, value) => total + value, 0);
const isCount = (value) => Number.isSafeInteger(value) && value >= 0;

function readStatus(dir, file) {
  const status = Number.parseInt(read(dir, file).trim(), 10);
  if (!Number.isInteger(status)) throw new Error(`invalid ${file}`);
  return status;
}

function result(name, status, findings = 0, category = null) {
  const scanner = {name, status, findings};
  if (category && status === "findings") scanner.category = category;
  return scanner;
}

// Run a parser; skipped steps stay skipped and any exception is an error.
function guarded(name, outcome, parse) {
  if (outcome === "skipped") return result(name, "skipped");
  try {
    return parse();
  } catch {
    return result(name, "error");
  }
}

// Classify from the scanner's native exit status (0 clean, 1 findings).
function byExitStatus(name, outcome, status, findings, category) {
  if (status === 1 && findings > 0) return result(name, "findings", findings, category);
  if (status === 0 && outcome === "success" && findings === 0) return result(name, "pass");
  return result(name, "error");
}

// Scorecard is informational: valid native JSON is a pass, never a finding.
const parseScorecard = (dir, outcome) => guarded("scorecard", outcome, () => {
  const checks = readJson(dir, "scorecard.json")?.checks;
  const valid = outcome === "success" && Array.isArray(checks) && checks.length > 0 &&
    checks.every((check) => {
      const name = check?.name ?? check?.Name;
      return typeof name === "string" && name.trim() !== "" && Number.isFinite(check.score ?? check.Score);
    });
  return result("scorecard", valid ? "pass" : "error");
});

const parseJsonArray = (dir, outcome, name, file, category) => guarded(name, outcome, () => {
  const raw = read(dir, file).trim();
  // JSONL (actionlint): one JSON value per line; an empty file means no findings.
  const findings = file.endsWith(".jsonl")
    ? raw.split(/\r?\n/).filter((line) => line.trim() !== "").flatMap((line) => JSON.parse(line))
    : JSON.parse(raw);
  if (!Array.isArray(findings)) return result(name, "error");
  if (findings.length) return result(name, "findings", findings.length, category);
  return result(name, outcome === "success" ? "pass" : "error");
});

const parseShellcheck = (dir, outcome) => guarded("shellcheck", outcome, () => {
  const data = readJson(dir, "shellcheck.json");
  const comments = Array.isArray(data) ? data : data?.comments;
  if (!Array.isArray(comments)) return result("shellcheck", "error");
  return byExitStatus("shellcheck", outcome, readStatus(dir, "shellcheck-status.txt"), comments.length, "shell");
});

const parseCheckov = (dir, outcome) => guarded("checkov", outcome, () => {
  const data = readJson(dir, "checkov.json");
  const summaries = (Array.isArray(data) ? data : [data]).map((report) => report?.summary);
  if (summaries.length === 0 || !summaries.every((summary) =>
    summary && isCount(summary.failed) && isCount(summary.skipped) && isCount(summary.parsing_errors))) {
    return result("checkov", "error");
  }
  // Parsing errors and target-controlled inline `checkov:skip=` suppressions
  // (honored regardless of segh's trusted config) are lost evidence.
  if (sum(summaries.map((summary) => summary.parsing_errors + summary.skipped)) > 0) {
    return result("checkov", "error");
  }
  const findings = sum(summaries.map((summary) => summary.failed));
  return byExitStatus("checkov", outcome, readStatus(dir, "checkov-status.txt"), findings, "misconfiguration");
});

const TRIVY_KINDS = [
  ["vulnerability", "Vulnerabilities"],
  ["secret", "Secrets"],
  ["misconfiguration", "Misconfigurations"],
];

function parseTrivy(dir, outcome) {
  const all = (status) => TRIVY_KINDS.map(([kind]) => result(`trivy-${kind}`, status));
  if (outcome === "skipped") return all("skipped");
  try {
    const data = readJson(dir, "trivy.json");
    // Trivy omits Results entirely when a valid scan has nothing to report.
    const rows = data?.Results === undefined && data?.SchemaVersion === 2 && typeof data.Trivy === "object" &&
      data.Trivy && !Array.isArray(data.Trivy) ? [] : data?.Results;
    if (!Array.isArray(rows) || !rows.every((row) => row && typeof row === "object" && !Array.isArray(row) &&
      TRIVY_KINDS.every(([, key]) => row[key] === undefined || Array.isArray(row[key])))) return all("error");
    const counts = TRIVY_KINDS.map(([, key]) => sum(rows.map((row) => row[key]?.length ?? 0)));
    // `--exit-code 1` must agree with the evidence: success iff no findings.
    if (outcome !== (sum(counts) === 0 ? "success" : "failure")) return all("error");
    return TRIVY_KINDS.map(([kind], index) => counts[index]
      ? result(`trivy-${kind}`, "findings", counts[index], kind)
      : result(`trivy-${kind}`, "pass"));
  } catch {
    return all("error");
  }
}

function parseDepScan(dir, outcome, enabled, preflightOutcome) {
  if (!enabled || (outcome === "skipped" && preflightOutcome !== "success")) return result("dep-scan", "skipped");
  if (outcome !== "success") return result("dep-scan", "error");
  try {
    if (fs.existsSync(path.join(dir, "dep-scan-skipped.txt"))) {
      return result("dep-scan", read(dir, "dep-scan-skipped.txt") === "no-dependencies\n" ? "skipped" : "error");
    }
    const bom = readJson(dir, "dep-scan-input.cdx.json");
    const vdr = readJson(dir, path.join("dep-scan", "input.vdr.json"));
    if (bom?.bomFormat !== "CycloneDX" || !Array.isArray(bom.components) || bom.components.length === 0 || vdr?.bomFormat !== "CycloneDX" ||
        (vdr.vulnerabilities !== undefined && !Array.isArray(vdr.vulnerabilities))) {
      return result("dep-scan", "error");
    }
    const findings = vdr.vulnerabilities?.length ?? 0;
    return findings > 0 ? result("dep-scan", "findings", findings, "vulnerability") : result("dep-scan", "pass");
  } catch {
    return result("dep-scan", "error");
  }
}

function buildSummary({resultsDir, env = process.env}) {
  const target = readJson(resultsDir, "target.json");
  if (!Number.isSafeInteger(target?.repository_id) || target.repository_id <= 0) throw new Error("invalid repository_id");
  if (typeof target.repository !== "string" || !target.repository.includes("/")) throw new Error("invalid repository");
  if (!/^[0-9a-f]{40}$/.test(target.commit_sha || "")) throw new Error("invalid commit_sha");
  const outcome = (name) => {
    const value = env[`${name}_OUTCOME`];
    return ["success", "failure", "cancelled", "skipped"].includes(value) ? value : "skipped";
  };

  const scanners = [
    parseScorecard(resultsDir, outcome("SCORECARD")),
    parseJsonArray(resultsDir, outcome("ZIZMOR"), "zizmor", "zizmor.json", "actions"),
    parseJsonArray(resultsDir, outcome("ACTIONLINT"), "actionlint", "actionlint.jsonl", "actions"),
    parseShellcheck(resultsDir, outcome("SHELLCHECK")),
    parseCheckov(resultsDir, outcome("CHECKOV")),
    ...parseTrivy(resultsDir, outcome("TRIVY")),
    parseDepScan(resultsDir, outcome("DEPSCAN"), env.DEPSCAN_ENABLED === "true", outcome("PREFLIGHT")),
  ];
  const statuses = scanners.map((scanner) => scanner.status);

  let overallStatus = "pass";
  if (outcome("CHECKOUT") !== "success" || outcome("TOOLS") === "failure" || outcome("VERSIONS") === "failure") overallStatus = "error";
  else if (outcome("PREFLIGHT") === "failure") overallStatus = "incomplete";
  else if (statuses.includes("error")) overallStatus = "error";
  else if (statuses.includes("findings")) overallStatus = "findings";
  else if (statuses.every((status) => status === "skipped")) overallStatus = "error";

  return {
    repository: {id: target.repository_id, full_name: target.repository, commit_sha: target.commit_sha},
    overall_status: overallStatus,
    scanners,
    evidence_artifact: `repository-scan-${target.repository_id}`,
  };
}

if (require.main === module) {
  try {
    const resultsDir = process.argv[2] || "results";
    const serialized = `${JSON.stringify(buildSummary({resultsDir}), null, 2)}\n`;
    if (Buffer.byteLength(serialized) > 32 * 1024) throw new Error("normalized summary exceeds 32 KiB");
    fs.writeFileSync(process.argv[3] || path.join(resultsDir, "summary.json"), serialized, {mode: 0o600});
  } catch (error) {
    console.error(`build-dashboard-summary: ${error.message}`);
    process.exit(1);
  }
}

module.exports = {buildSummary};
