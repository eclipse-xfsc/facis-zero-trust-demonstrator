#!/usr/bin/env python3
"""What every job that holds a credential of the environment `release` keeps to, read from the workflows.

The scripts have cases of their own (signing-target_test.sh, tsa-zone-data_test.sh, registry_test.sh).
This holds the workflows to calling them: in the right job, before the first credential, with every
variable the job reads, and with nothing that lets the job go on after a refusal. The guarding steps are
run as they are written. Then each guard is broken on purpose, and the break has to be found.

    scripts/supplychain/signing-workflows_test.py       (needs PyYAML, bash, git and jq)
"""
import copy
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[2]
SECRET = re.compile(r"secrets\.(?:COSIGN_|METADATA_|HARBOR_|CHART_REGISTRY_|POLICY_REGISTRY_|SIGNING_)")
SELECTOR = re.compile(r"vars\.(SIGNING_(?:KEY_SOURCE|TRANSIT_KEY|TRANSIT_PATH|VAULT_ADDR)|METADATA_KEY_SOURCE"
                      r"|HARBOR_HOST|HARBOR_PROJECT|POLICY_REGISTRY|CHART_REGISTRY)\b")
NAME_ONLY = re.compile(r"vars\.(\w+) != '' && '\1' \|\| ''")  # says that it is set, never its value
LABELS = "${{ needs.signing-runner.outputs.labels }}"
LOGINS = {  # a login, and what undoes it
    re.compile(r"registry-login\.sh$", re.M): 'docker logout "$REGISTRY_HOST"',
    re.compile(r"registry-login\.sh \"\$RUNNER_TEMP/verify-docker\""):
        'docker --config "$RUNNER_TEMP/verify-docker" logout "$REGISTRY_HOST"',
    re.compile(r"docker login ghcr\.io"): "docker logout ghcr.io",
}
HELM_LOGIN, HELM_LOGOUT = "helm registry login", """trap 'helm registry logout "${CHART_REGISTRY%%/*}"' EXIT"""


def run_of(step):
    return "\n".join(line for line in step.get("run", "").splitlines() if not line.lstrip().startswith("#"))


def outcome(step, **env):
    """Runs the step as GitHub does (bash -e): its exit code, and what it wrote to GITHUB_ENV."""
    with tempfile.TemporaryDirectory() as tmp:
        file = pathlib.Path(tmp, "env")
        file.touch()
        base = {"PATH": os.environ["PATH"], "HOME": tmp, "RUNNER_TEMP": tmp, "GITHUB_ENV": str(file)}
        done = subprocess.run(["bash", "-e", "-c", step["run"]], cwd=ROOT, env={**base, **env}, capture_output=True)
        return done.returncode, file.read_text()


def find(job, words):
    return [(i, s) for i, s in enumerate(job.get("steps", [])) if words in run_of(s)]


def selectors(job):
    return set(SELECTOR.findall(NAME_ONLY.sub("", json.dumps(job))))


def check_job(where, flow, job, found):
    steps = job["steps"]
    if job.get("environment") != "release" or job.get("continue-on-error"):
        found.append(f"{where}: reads the environment's credentials without naming it, or goes on after a failure")
    first = next((i for i, s in enumerate(steps) if SECRET.search(json.dumps(s)) or "docker login" in run_of(s)), len(steps))
    if SECRET.search(json.dumps(job.get("env", {}))):
        first = 0

    # The runner and the hosts are shown, and the runner checked, before that.
    labels = LABELS if LABELS[4:-3] in str(job["runs-on"]) else json.dumps([job["runs-on"]])
    target = find(job, "signing-target.sh job")
    if len(target) != 1 or target[0][0] >= first:
        found.append(f"{where}: the runner and hosts are not settled before the first credential")
    else:
        step = target[0][1]
        shown = {n for n in selectors(job) if step.get("env", {}).get(n) == "${{ vars.%s }}" % n}
        if "if" in step or step.get("continue-on-error") or step.get("env", {}).get("LABELS") != labels:
            found.append(f"{where}: the check of the runner can be skipped, or reads other labels")
        if selectors(job) - shown:
            found.append(f"{where}: not shown before use: {sorted(selectors(job) - shown)}")
        if outcome(step, LABELS='["ztd-signing"]', RUNNER_ENVIRONMENT="github-hosted")[0] == 0:
            found.append(f"{where}: another kind of runner than the labels name is accepted")
        for source in sorted(n for n in selectors(job) if n.endswith("_KEY_SOURCE")):
            # As the job would run it: only what the step itself is given can stop it.
            given = {n: "interim" for n in shown if n.endswith("_KEY_SOURCE")}
            given.update({source: "client"} if source in shown else {})
            if outcome(step, LABELS='["ubuntu-latest"]', RUNNER_ENVIRONMENT="github-hosted", **given)[0] == 0:
                found.append(f"{where}: {source}=client is accepted on GitHub's runner")

    # A job before it, with no environment, refuses the same variables on the repository.
    refused = set()
    for name in [job["needs"]] if isinstance(job.get("needs"), str) else job.get("needs", []):
        before = flow["jobs"][name]
        for i, step in find(before, "signing-target.sh repository"):
            late = [s for s in before["steps"][:i] if s.get("id") == "labels"]
            only = step.get("if")
            whole = only is None or (only == "github.event_name == 'release'" and only in job.get("if", ""))
            if (whole and not late and not before.get("environment") and not before.get("continue-on-error")
                    and not step.get("continue-on-error")
                    and outcome(step, ON_REPOSITORY=" HARBOR_HOST ")[0] != 0 and outcome(step, ON_REPOSITORY=" ")[0] == 0):
                refused |= set(NAME_ONLY.findall(step["env"]["ON_REPOSITORY"]))
    if selectors(job) - refused:
        found.append(f"{where}: not refused on the repository: {sorted(selectors(job) - refused)}")

    # A login stays on the machine until it is undone, and a runner of our own outlives the job.
    for i, step in enumerate(steps):
        for login, logout in LOGINS.items():
            undone = any(logout in run_of(s) and "always()" in str(s.get("if", "")) for s in steps[i + 1:])
            if login.search(run_of(step)) and not undone:
                found.append(f"{where}: no `{logout}` that always runs after the login")
        if HELM_LOGIN in run_of(step) and HELM_LOGOUT not in run_of(step).split(HELM_LOGIN, 1)[1]:
            found.append(f"{where}: the chart registry's login is not undone")


def problems(flows):
    found = []
    for file, flow in flows.items():
        for name, job in flow["jobs"].items():
            if job.get("environment") in ("ionos", "admission-evidence"):
                continue  # credentials of their own, and no signing
            if SECRET.search(json.dumps(job)) or selectors(job) or LABELS[4:-3] in str(job.get("runs-on")):
                check_job(f"{file} {name}", flow, job, found)

    # What enters the signed, public TSA bundle is a file the zone's name selects, never a path.
    job = copy.deepcopy(flows["tsa-policy.yml"]["jobs"]["publish"])
    select, login = find(job, "tsa-zone-data.sh"), find(job, "docker login")
    if len(select) != 1 or not login or select[0][0] >= login[0][0]:
        return found + ["tsa-policy.yml: the zone data is not settled before the login"]
    with tempfile.NamedTemporaryFile("w", suffix=".json") as file:
        file.write('{"config": {}}')
        file.flush()
        code, written = outcome(select[0][1], ZONE=file.name)
    if code == 0 or written or outcome(select[0][1], ZONE="none") != (0, "DATA=\n"):
        found.append("tsa-policy.yml: a path given as the zone is not refused")
    del job["if"], select[0][1]["env"]["ZONE"]
    if "inputs." in json.dumps(job) or json.dumps(job).count("DATA=") != 1:
        found.append("tsa-policy.yml: an input reaches the bundle by another way")
    return found


def job(flows, file, name):
    return flows[file + ".yml"]["jobs"][name]


def step(flows, file, name, words):
    return find(job(flows, file, name), words)[0][1]


def drop(flows, file, name, words):
    steps = job(flows, file, name)["steps"]
    steps.remove(find({"steps": steps}, words)[0][1])


def swap(target, key, old, new):
    assert old in target[key], (old, target[key])
    target[key] = target[key].replace(old, new)


JOB, REPOSITORY = "signing-target.sh job", "signing-target.sh repository"
BREAKS = {
    "the target step is gone": lambda f: drop(f, "tsa-policy", "publish", JOB),
    "the target step is commented out": lambda f: swap(step(f, "sbom", "sbom", JOB), "run", "scripts/", "# scripts/"),
    "the target step may fail": lambda f: step(f, "release", "candidate", JOB).update({"continue-on-error": True}),
    "the target step comes after the credentials": lambda f: job(f, "policy-publish", "publish")["steps"].append(
        job(f, "policy-publish", "publish")["steps"].pop(find(job(f, "policy-publish", "publish"), JOB)[0][0])),
    "the source of the metadata key is not looked at": lambda f: step(f, "release", "candidate", JOB).update(
        run="unset METADATA_KEY_SOURCE\nscripts/supplychain/" + JOB),
    "a host is no longer shown": lambda f: step(f, "release", "release", JOB)["env"].pop("CHART_REGISTRY"),
    "the repository check does nothing": lambda f: step(f, "sbom", "signing-runner", REPOSITORY).update(run="true # " + REPOSITORY),
    "the repository check may fail": lambda f: step(f, "release", "signing-runner", REPOSITORY).update({"continue-on-error": True}),
    "the repository check comes after the labels": lambda f: job(f, "sbom", "signing-runner")["steps"].append(
        job(f, "sbom", "signing-runner")["steps"].pop(find(job(f, "sbom", "signing-runner"), REPOSITORY)[0][0])),
    "a variable is missing from it": lambda f: swap(
        step(f, "policy-publish", "signing-runner", REPOSITORY)["env"], "ON_REPOSITORY", "vars.POLICY_REGISTRY", "vars.OTHER"),
    "the charts job leaves the environment": lambda f: job(f, "ci", "release-charts").pop("environment"),
    "the chart registry is not refused on the repository": lambda f: drop(f, "ci", "release-set", REPOSITORY),
    "a logout only runs on success": lambda f: step(f, "release", "candidate", "docker logout").pop("if"),
    "the second Docker config stays logged in": lambda f: swap(
        step(f, "admission-fixtures", "fixtures", "verify-docker\" logout"), "run", "docker --config", "# docker --config"),
    "the chart registry stays logged in": lambda f: swap(step(f, "ci", "release-charts", HELM_LOGIN), "run", "trap ", "# trap "),
    "a refused zone falls back to the input": lambda f: swap(
        step(f, "tsa-policy", "publish", "tsa-zone-data.sh"), "run", '/zone-data")"', '/zone-data" || echo "$ZONE")"'),
    "the input is used directly": lambda f: step(f, "tsa-policy", "publish", "publish-tsa-bundle.sh")["env"].update(
        DATA="${{ inputs.zone }}"),
}


def main():
    flows = {p.name: yaml.safe_load(p.read_text(encoding="utf-8")) for p in (ROOT / ".github/workflows").glob("*.yml")}
    today = problems(flows)
    failures = list(today)
    for line in failures:
        print("FAIL ", line)
    if not failures:
        print("ok    every job that holds a credential of the environment is guarded")
    for name, change in BREAKS.items():
        broken = copy.deepcopy(flows)
        change(broken)
        if set(problems(broken)) - set(today):
            print(f"ok    found when {name}")
        else:
            failures.append(name)
            print(f"FAIL  not found when {name}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
