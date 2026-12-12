"""Verify the locked aggregate and anonymous paired outcomes with Python 3.10+.

This checks recorded evidence. It never fetches, loads or executes sample packages.
"""
from __future__ import annotations

import argparse
from collections import Counter
from fractions import Fraction
import hashlib
import json
from pathlib import Path
import statistics
import sys

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parents[2]
sys.path.insert(0, str(ROOT / "paired"))
sys.path.insert(0, str(ROOT / "stats"))
import paired
import binom_check

ALERT = {"suspicious", "dangerous"}
LEVELS = ["safe", "unknown", "suspicious", "dangerous", "error"]
COVERAGE = ["complete", "partial", "unavailable"]
FIELDS = ["id", "label", "base", "candidate", "baseCoverage", "candidateCoverage"]


def check(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read(name, expected=None):
    path = ROOT / name
    if expected:
        check(digest(path) == expected, f"digest mismatch in {name}")
    return json.loads(path.read_bytes())


def verify_sources(evidence, dist):
    lock = read("candidate-lock.json", evidence["lockSha256"])
    check(lock["candidate"] == evidence["candidate"] and lock["base"] == evidence["base"], "revision mismatch")
    protocol = read("protocol.json", lock["protocolSha256"])
    check(protocol["base"] == lock["base"] and protocol["sourcePins"]["priorReserve"] == lock["selectionSha256"], "protocol drift")
    base = read("baseline-runtime.json", lock["baseBuild"])
    files = read("runtime.json", lock["candidateBuild"])
    check(len(files) == lock["files"] and bool(base), "runtime file counts")
    if dist:
        actual = {p.relative_to(dist).as_posix(): digest(p) for p in dist.rglob("*")
                  if p.is_file() and p.suffix in {".js", ".json"}}
        check(files == actual, "runtime does not match the locked candidate")
    proof = read("acceptance.json", evidence["acceptanceSha256"])
    owners = read("owner-files.json", proof["filesSha256"])
    check(len(owners) == proof["unchanged"] == len({r["path"] for r in owners}), "author file counts")
    for r in owners:
        file = (REPO / r["path"]).resolve()
        check(file.is_relative_to(REPO) and digest(file) == r["sha256"], "changed author file " + r["path"])
    check(digest(ROOT / "controls/controls.jsonl") == lock["registrations"]["owners/A10/controls.jsonl"], "control roster")
    check(len(proof["metadataChecks"]) == lock["arms"]["registryControls"] and
          all(all(item["checks"].values()) for item in proof["metadataChecks"]), "metadata checks")
    return lock


def counts(rows, key, options):
    counter = Counter(r[key] for r in rows)
    check(set(counter) <= set(options), "unrecognized " + key)
    return {k: counter[k] for k in options}


def matrix(rows, before, after, labels):
    observed = Counter((r[before], r[after]) for r in rows)
    return {a: {b: observed[a, b] for b in labels} for a in labels}


def score(rows):
    paired_rows = [r for r in rows if "candidate" in r]
    check(paired_rows, "empty panel")
    labels = {r["label"] for r in rows}
    check(len(labels) == 1, "report labels separately")
    label = next(iter(labels))
    payload = "\n".join(json.dumps({k: r[k] for k in FIELDS}) for r in paired_rows)
    report = paired.score_paired_records(paired.parse_jsonl_records(payload))
    result = report["by_label"][label]
    check(result["total"] == len(paired_rows), "score count mismatch")
    check(result["verdict_transition_5x5"] == matrix(paired_rows, "base", "candidate", LEVELS), "verdict migration")
    check(result["coverage"]["transition_3x3"] == matrix(paired_rows, "baseCoverage", "candidateCoverage", COVERAGE),
          "coverage migration")
    output = {"registered": len(rows), "scored": len(paired_rows), "statuses": dict(Counter(r["status"] for r in rows))}
    for side in ["base", "candidate"]:
        levels = counts(paired_rows, side, LEVELS)
        coverage = counts(paired_rows, side + "Coverage", COVERAGE)
        alerts = sum(levels[x] for x in ALERT)
        check(result[side + "_verdict_counts"] == levels and result["coverage"][side + "_counts"] == coverage,
              "outcome totals")
        check(result["alert_changes"][side + "_alerts"] == alerts, "alert count mismatch")
        output[side] = {"alerts": alerts, **levels, "coverage": coverage}
    new = [r["id"] for r in paired_rows if r["base"] not in ALERT and r["candidate"] in ALERT]
    lost = [r["id"] for r in paired_rows if r["base"] in ALERT and r["candidate"] not in ALERT]
    check(result["alert_changes"]["non_alert_to_alert"] == len(new) and
          result["alert_changes"]["alert_to_non_alert"] == len(lost), "alert changes")
    output["newAlerts"] = new
    output["lostAlerts"] = lost
    output["safeToUnresolved"] = [r["id"] for r in paired_rows if r["base"] == "safe" and r["candidate"] in {"unknown", "error"}]
    output["coverageLosses"] = [r["id"] for r in paired_rows if r["baseCoverage"] == "complete" and r["candidateCoverage"] != "complete"]
    return output

def compare_signals(malware, controls):
    def safe_sets(rows):
        return Counter(tuple(sorted(r["candidateRules"])) for r in rows if r.get("candidate") == "safe")
    missed = safe_sets(malware)
    clear = safe_sets(controls)
    shared = sum(n for key, n in missed.items() if key in clear)
    return {
        "missedSafe": sum(missed.values()), "clearedControls": sum(clear.values()),
        "sharedWithControls": shared,
        "maxAdditionalAlertsWithNoLostClearances": sum(missed.values()) - shared,
        "groups": [{"rules": list(key), "missed": missed[key], "controls": clear[key]} for key in sorted(missed)],
    }


def compare_panels(evidence, lock):
    panels = {}
    for name, pin in evidence["panels"].items():
        path = ROOT / "panels" / (name + ".jsonl")
        check(digest(path) == pin["sha256"], f"{name} input digest")
        rows = [json.loads(line) for line in path.read_bytes().splitlines()]
        check(len(rows) == pin["rows"] == len(set(r["id"] for r in rows)), name + " row count")
        present = [r.get("archiveSha256") for r in rows if r.get("archiveSha256")]
        check(len(present) == len(set(present)), name + " duplicate archive")
        for row in rows:
            scored = row["status"] in {"verified", "missing-archive"}
            check(("base" in row) == ("candidate" in row) == scored, name + " score status")
            if row["status"] == "verified":
                check(len(row["archiveSha256"]) == 64, name + " archive digest")
            if row["status"] == "missing-archive":
                check(name == "original" and row["base"] == row["candidate"] == "unknown" and
                      row["baseCoverage"] == row["candidateCoverage"] == "unavailable", "unavailable input")
        panels[name] = rows
    for name, arm in [("controls", "registryControls"), ("fresh", "seededRegistryMalware"),
                      ("holdout", "sourceReserve"), ("development", "sourceDevelopment")]:
        check(len(panels[name]) == lock["arms"][arm], "registered panel size")
    check(sum(evidence["metadata"].values()) == 300 and evidence["metadata"]["pinned"] == len(panels["fresh"]),
          "registry selection counts")
    check(all(not r["regressionOverlap"] and not r["withinOverlap"] for r in panels["holdout"]), "reserve overlap")
    old_archives = {r.get("archiveSha256") for panel in ("history", "anchors", "development", "original") for r in panels[panel]}
    check(not any(r["archiveSha256"] in old_archives for r in panels["holdout"]), "duplicate reserve archive")
    check(sum(len(r["panels"]) for r in panels["history"]) == 177, "history coordinate count")
    groups = {k: v for k, v in panels.items() if k != "original"}
    for label in ("malicious", "benign"):
        groups["original-" + label] = [r for r in panels["original"] if r["label"] == label]
    groups["screened"] = [r for r in panels["history"] if r["screened"]]
    groups["late"] = [r for r in panels["history"] if "post-pause" in r["panels"]]
    groups["withoutVerifiedReferences"] = [r for r in groups["screened"] if "candidate" in r and
                                            not r["baseReferenceCount"] and not r["candidateReferenceCount"]]
    for name in ("fresh", "controls"):
        groups[name + "-unmatched"] = [r for r in panels[name] if r["status"] == "verified"
                                         and not r["priorOverlap"] and not r["withinOverlap"]]
    for context in (True, False):
        groups["reserve-context-" + str(context).lower()] = [r for r in panels["holdout"] if r["behaviorContext"] == context]
    results = {name: score(rows) for name, rows in groups.items()}
    return {
        "panels": results,
        "ruleSetOverlap": {
            "reserveVsAnchors": compare_signals(groups["holdout"], groups["anchors"]),
            "reserveVsUnmatchedControls": compare_signals(groups["holdout"], groups["controls-unmatched"]),
            "screenedVsAnchors": compare_signals(groups["screened"], groups["anchors"]),
        },
    }


def compare_historical(evidence):
    old = read("historical.json", evidence["historicalRowsSha256"])
    ref = evidence["previous"]
    batch = ref["originalBatch"]
    current = [json.loads(s) for s in (ROOT / "panels/original.jsonl").read_bytes().splitlines()]
    previous = old["records"]
    check(old["sourceSha256"] == ref["sourceSha256"] and old["requestedModel"] == batch["model"], "historical source")
    check(all((a["id"], a["label"]) == (b["id"], b["label"]) for a, b in zip(previous, current, strict=True)),
          "original case identity")
    check(sum(x["calls"] for x in previous) == batch["calls"], "historical call count")
    check(sum(x["input"] + x["output"] for x in previous) == batch["totalTokens"], "historical tokens")
    positive = [r for r in previous if r["label"] == "malicious"]
    normal = [r for r in previous if r["label"] == "benign"]
    for field, key, flags, clear in [("model", "modelOnly", {"malicious"}, "benign"),
                                     ("combined", "combined", ALERT, "safe")]:
        metrics = ref[key]
        for group, names in [(positive, ("detected", "falseSafe", "abstainedPositive")),
                             (normal, ("fp", "tn", "abstainedNegative"))]:
            observed = [sum(r[field] in flags for r in group), sum(r[field] == clear for r in group),
                        sum(r[field] == "unknown" for r in group)]
            check(observed == [metrics[k] for k in names] and sum(observed) == len(group), "historical verdicts")
    truncated = [r for r in previous if r["reason"] == "length-limited"]
    check(all(r["output"] == old["outputCap"] for r in truncated), "output limit")
    transitions = [(a, b) for a, b in zip(previous, current) if a["label"] == "malicious"]
    # Feasibility of reusing the recorded responses at their actual token costs.
    # No selection or inference on new packages is implied by this calculation.
    limit = batch["maximumTokensAtOneHundredth"]
    calls = [a for a in previous if a["calls"] == 1]
    costs = sorted(a["input"] + a["output"] for a in calls)
    affordable = sum(sum(costs[:n]) <= limit for n in range(1, len(costs) + 1))
    fit = [a for a in calls if a["input"] + a["output"] <= limit]
    return {
        "inputTokens": sum(r["input"] for r in calls),
        "outputTokens": sum(r["output"] for r in calls),
        "individuallyAffordable": len(fit),
        "maximumCallsAtRecordedCost": affordable,
        "inputAloneOverBatchBudget": sum(r["input"] > limit for r in calls),
        "cheapestTwoCombinedTokens": sum(costs[:2]),
        "modelAlertsAmongAffordable": sum(r["model"] == "malicious" for r in fit),
        "limitCases": len(truncated),
        "limitMalicious": sum(r["label"] == "malicious" for r in truncated),
        "limitTokens": sum(r["input"] + r["output"] for r in truncated),
        "limitNowAlert": sum(b["candidate"] in ALERT for a, b in transitions if a in truncated),
        "combinedUnknownNowSafe": [b["id"] for a, b in transitions if a["combined"] == "unknown" and b["candidate"] == "safe"],
        "combinedAlertNowNonAlert": [b["id"] for a, b in transitions if a["combined"] in ALERT and b["candidate"] not in ALERT],
    }


def compare_performance(evidence):
    old = evidence["previous"]["originalBatch"]
    cold = read("timings.json", evidence["timingSha256"])
    rounds = cold["rounds"]
    check(len(rounds) == 7 and cold["build"] == digest(ROOT / "runtime.json"), "timed candidate")
    check(all(r["modelCalls"] == r["tokens"] == 0 for r in rounds)
          and evidence["tokens"] == evidence["modelCalls"] == 0, "model usage")
    check(all(r["detected"] == r["advisoryMatches"] == 18 and r["safe"] == 12 and
              r["falseAlerts"] == r["normalUnresolved"] == 0 for r in rounds), "indexed outcomes")
    times = [r["wallMs"] for r in rounds]
    median = statistics.median(times)
    goal = old["historicalBatchWallMs"] / 100
    successes = sum(v <= goal for v in times)
    check(median == cold["medianMs"] and successes == cold["withinTarget"] and goal == cold["thresholdMs"], "timing")
    check(old["totalTokens"] // 100 == old["maximumTokensAtOneHundredth"], "token budget")
    return {"medianMs": round(median, 3), "relativeSpeed": round(old["historicalBatchWallMs"] / median, 3),
            "withinTarget": successes, "thresholdMs": goal, "indexMatched": 18, "modelTokens": 0}

def statistical_boundary(evidence):
    previous = evidence["previous"]["combined"]
    total = previous["malicious"]
    errors = total - previous["detected"]
    target = Fraction(errors, 100 * total)
    # Exact adjacent integer check, independent of the floating point solver.
    trials = 1
    while (1 - target) ** trials > Fraction(1, 20):
        trials += 1
    for n in (trials - 1, trials):
        check_result = binom_check.evaluate_comparative_trial(
            baseline_errors=errors, baseline_total=total, improvement_factor=100,
            confidence="0.95", trial_errors=0, trial_total=n)
        check(check_result["min_zero_error_trials"] == trials and check_result["supports_target"] == (n >= trials),
              "zero-miss boundary")
    return {"targetMissFraction": str(target), "zeroMissMinimumOneSided95": trials,
            "hypotheticalZeroMissUpperBoundAt47": round(1 - 0.05 ** (1 / 47), 10)}


def summarize(dist=None):
    evidence = read("evidence.json")
    lock = verify_sources(evidence, dist)
    result = compare_panels(evidence, lock)
    result.update(timing=compare_performance(evidence), statistics=statistical_boundary(evidence),
                  oldReview=compare_historical(evidence))
    return result


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--runtime", type=Path, help="Also verify the candidate dist directory")
    cli.add_argument("--json", action="store_true", help="Write the verified result to stdout")
    args = cli.parse_args()
    summary = summarize(args.runtime)
    check(read("summary.json") == summary, "recorded summary differs from computed results")
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print("Verified file hashes, panel counts, paired verdicts, coverage, timing and statistical boundary.")
        for name, panel in summary["panels"].items():
            print(f"{name:32} alerts {panel['base']['alerts']:3} -> {panel['candidate']['alerts']:3}"
                  f"   scored {panel['scored']:3}/{panel['registered']:3}")


if __name__ == "__main__":
    main()
