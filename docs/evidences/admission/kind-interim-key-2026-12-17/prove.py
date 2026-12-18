#!/usr/bin/env python3
"""Admission with the zone file's own settings and the interim key, on a throwaway kind cluster.

  prove.py <kubeconfig of an empty kind cluster> <new output directory>

Installs the umbrella's admission release from deployment/helm/ztd/zones/zone-a.yaml (kind-values.yaml
beside this file holds the two values changed for kind), then, in every namespace the policy applies to,
submits one workload of each ordinary kind three times: with an image of a published release, with the test
image signed by the interim key, and with the same test image, the same digest, from a repository where
nothing is signed. The first two must be admitted and their pods must run; the third must be refused by the
API server with ADM-UNSIGNED and no other code, with no pod at any moment (a watch over the whole run).
The images are public and are read without a login; the private key is neither needed nor used.

A verification that does not finish in the provider's one second is refused with ADM-PROVIDER-DOWN, and is
asked again; the number of requests is recorded, and that code is never taken as the refusal looked for.

Needs kubectl, helm, jq, curl, git, openssl, python3 with PyYAML, and once per checkout
`helm dependency build deployment/helm/ztd`.
"""
import datetime, hashlib, base64, json, os, platform, re, subprocess, sys, threading, time
import yaml

if len(sys.argv) != 3:
    sys.exit(__doc__)
os.environ["KUBECONFIG"] = os.path.abspath(sys.argv[1])
out = os.path.abspath(sys.argv[2])
if os.path.exists(out):
    sys.exit(f"{out} exists")
here = os.path.dirname(os.path.abspath(__file__))
repo = subprocess.run(["git", "-C", here, "rev-parse", "--show-toplevel"], capture_output=True, text=True, check=True).stdout.strip()
os.chdir(repo)

LABEL = "facis.ztd/admission-proof"
ROLE = "facis.ztd/proof-image"          # release | control | unsigned, on every workload and pod of the run
ZONE_A, ZONE_B = (f"deployment/helm/ztd/zones/zone-{z}.yaml" for z in "ab")
KEY = "docs/contracts/keys/interim-cosign.pub"
MANIFEST = "docs/evidences/release-verified-2026-12-11/release-manifest.json"
KINDS = ["Pod", "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob"]
API = {"Pod": "v1", "Deployment": "apps/v1", "StatefulSet": "apps/v1", "DaemonSet": "apps/v1", "Job": "batch/v1", "CronJob": "batch/v1"}
NS = "gatekeeper-system"
failures = 0


def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def run(*a, text=None, check=True):
    r = subprocess.run(a, input=text, capture_output=True, text=True)
    if check and r.returncode:
        raise RuntimeError(f"{' '.join(a[:6])}: {r.stderr.strip()}")
    return r


def get(*a):
    return json.loads(run("kubectl", "get", *a, "-o", "json").stdout)


def say(line):
    print(line, flush=True)
    with open(f"{out}/verdict.txt", "a") as f:
        f.write(line + "\n")


def judge(ok, text, detail=""):
    global failures
    failures += not ok
    say(("PASS  " if ok else "FAIL  ") + text + ("" if ok or not detail else f": {detail}"))
    return ok


def write(name, data):
    with open(f"{out}/{name}", "w") as f:
        json.dump(data, f, indent=2)
        f.write("\n")


def fingerprint(pem):
    der = base64.b64decode("".join(l for l in pem.splitlines() if l and not l.startswith("-----")))
    return hashlib.sha256(der).hexdigest()


# ---- the workloads -------------------------------------------------------------------------------------

def workload(kind, name, ns, image, role):
    """One ordinary workload of a kind; the three images' manifests differ in the name, the role and the image."""
    c = {"name": "app", "image": image,
         "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}}}
    if role == "release":
        # The zone's protected resource, started as its image starts; Ready is its own port answering.
        c["readinessProbe"] = {"tcpSocket": {"port": 8086}, "periodSeconds": 2}
    else:
        c["command"] = ["sleep", "3600"]
    labels = {"app": name, ROLE: role}
    spec = {"terminationGracePeriodSeconds": 1, "automountServiceAccountToken": False, "containers": [c],
            "securityContext": {"runAsNonRoot": True, "runAsUser": 65534, "seccompProfile": {"type": "RuntimeDefault"}}}
    meta = {"name": name, "namespace": ns, "labels": labels}
    template = {"metadata": {"labels": labels}, "spec": spec}
    if kind in ("Job", "CronJob"):
        spec["restartPolicy"] = "Never"
        template = {"template": template, "backoffLimit": 0}
    if kind == "Pod":
        body = spec
    elif kind == "Job":
        body = template
    elif kind == "CronJob":
        body = {"schedule": "* * * * *", "concurrencyPolicy": "Forbid", "jobTemplate": {"metadata": {"labels": labels}, "spec": template}}
    else:
        body = {"selector": {"matchLabels": {"app": name}}, "template": template}
        if kind == "StatefulSet":
            body["serviceName"] = name
    return {"apiVersion": API[kind], "kind": kind, "metadata": meta, "spec": body}


def submit(obj, dry=False):
    """The API server's final answer: (created, answer, requests). Asks again only after a time-out of the verifier."""
    text = json.dumps(obj)
    for n in range(1, 91):
        r = run("kubectl", "create", "-f", "-", *(["--dry-run=server"] if dry else []), text=text, check=False)
        answer = (r.stdout + r.stderr).strip()
        if r.returncode == 0 or not ("ADM-PROVIDER-DOWN" in answer or "failed calling webhook" in answer):
            break
        time.sleep(1)
    return r.returncode == 0, answer, n


def codes(answer):
    return sorted(set(re.findall(r"\bADM-[A-Z]+(?:-[A-Z]+)*\b", answer)))


def pods(ns, name):
    return get("pods", "-n", ns, "-l", f"app={name}")["items"]


def state(p):
    cs = (p["status"].get("containerStatuses") or [{}])[0]
    return {"pod": p["metadata"]["name"], "uid": p["metadata"]["uid"], "phase": p["status"].get("phase"), "ready": cs.get("ready", False),
            "restarts": cs.get("restartCount"), "image": p["spec"]["containers"][0]["image"], "imageID": cs.get("imageID", "")}


def running(ns, name, image, seconds=240):
    """The workload's pod Running and Ready on the digest that was submitted, and its state."""
    last = None
    for _ in range(seconds // 2):
        for p in pods(ns, name):
            last = state(p)
            if last["phase"] == "Running" and last["ready"] and last["image"] == image and last["imageID"].endswith(image.split("@")[1]):
                return True, last
        time.sleep(2)
    return False, last


def refused(answer, image):
    """Refused by the webhook, by the signature constraint, for this image, with the one code."""
    return ('admission webhook "validation.gatekeeper.sh" denied the request' in answer and "[ztd-verified-images]" in answer
            and image in answer and codes(answer) == ["ADM-UNSIGNED"])


def absent(kind, ns, name):
    r = run("kubectl", "get", kind, name, "-n", ns, check=False)
    return r.returncode != 0 and "NotFound" in r.stderr and not pods(ns, name)


rows, refusals, states = [], [], []


def row(scope, kind, role, answer, requests, result):
    rows.append([scope, kind, role, answer, str(requests), result])


# ---- the run -------------------------------------------------------------------------------------------

context = run("kubectl", "config", "current-context").stdout.strip()
if not context.startswith("kind-"):
    sys.exit(f"{context} is not a kind cluster")
if [n["metadata"]["name"] for n in get("namespaces")["items"] if n["metadata"]["name"] == NS]:
    sys.exit(f"the cluster already has {NS}; give an empty one")
os.makedirs(out)
node = get("nodes")["items"][0]
environment = {
    "commit": run("git", "rev-parse", "HEAD").stdout.strip(), "cleanTree": not run("git", "status", "--porcelain").stdout.strip(),
    "startedAt": now(), "workstation": f"{platform.system()} {platform.machine()}", "kubernetes": node["status"]["nodeInfo"]["kubeletVersion"],
    "nodeArchitecture": node["status"]["nodeInfo"]["architecture"], "nodes": len(get("nodes")["items"]), "registryCredentials": False}

images = {i["repository"].rsplit("/", 1)[1]: f"{i['repository']}@{i['digest']}" for i in json.load(open(MANIFEST))["images"]}
zones = {z: yaml.safe_load(open(z)) for z in (ZONE_A, ZONE_B)}
trusted = zones[ZONE_A]["admissionProvider"]["trust"]["repositories"][0]
RELEASE = images["protected-resource"]
base = next(l.split("@")[1].strip() for l in open("scripts/tools/pins.env") if l.startswith("TEST_BASE_IMAGE="))
CONTROL, UNSIGNED = f"{trusted}/fixtures/app@{base}", f"{trusted}/fixtures/unsigned@{base}"
IMAGE = {"release": RELEASE, "control": CONTROL, "unsigned": UNSIGNED}

# Every pod of an unsigned workload, from before the first one is submitted to the end.
watched = {}
watch = subprocess.Popen(["kubectl", "get", "--raw", f"/api/v1/pods?watch=1&timeoutSeconds=14400&labelSelector={ROLE.replace('/', '%2F')}%3Dunsigned"],
                         stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)


def follow():
    for line in watch.stdout:
        pod = json.loads(line)["object"]
        meta, phase = pod["metadata"], pod["status"].get("phase")
        seen = watched.setdefault(meta["uid"], {"namespace": meta["namespace"], "pod": meta["name"], "firstSeen": now(), "phases": []})
        if seen["phases"][-1:] != [phase]:
            seen["phases"].append(phase)


threading.Thread(target=follow, daemon=True).start()

say("== The admission release, from zone A's file")
env = dict(os.environ, KUBE_CONTEXT=context, ZONE_VALUES=ZONE_A, ZONE_VALUES_EXTRA=f"{here}/kind-values.yaml")
r = subprocess.run(["scripts/install-zone/install.sh", "install", "gatekeeper"], env=env, capture_output=True, text=True)
with open(f"{out}/install.log", "w") as f:
    f.write("\n".join(l for l in (r.stdout + r.stderr).replace(repo + "/", "").splitlines() if l.startswith("install-zone:") or r.returncode) + "\n")
if not judge(r.returncode == 0, "scripts/install-zone/install.sh install gatekeeper", (r.stdout + r.stderr)[-600:]):
    sys.exit(1)

blocks = ("gatekeeper", "admissionProvider", "admissionPool", "admission")
a, b = ({k: z.get(k) for k in blocks} for z in zones.values())
judge(a == b, "the two zone files have the same admission settings, so one install stands for both")
policy = json.loads(get("configmap", "ztd-admission-provider-trust", "-n", NS)["data"]["policy.json"])
live, committed = fingerprint(policy["publicKeys"]), fingerprint(open(KEY).read())
judge(live == committed and policy["publicKeys"].count("BEGIN PUBLIC KEY") == 1, f"the one trusted key is {KEY}", f"{live}, {committed}")
judge(policy["repositories"] == a["admissionProvider"]["trust"]["repositories"] and not policy.get("allowedDigests"),
      "the trusted repository is the zone file's, and no digest is allow-listed, as in the zone file", json.dumps(policy))
provider = get("deployment", "ztd-admission-provider", "-n", NS)
want = "{repository}@{digest}".format(**a["admissionProvider"]["image"])
judge(provider["spec"]["template"]["spec"]["containers"][0]["image"] == want and provider["status"].get("readyReplicas") == a["admissionProvider"]["replicas"],
      "the provider runs the image and the replicas of the zone file")
constraints = {}
for kind, file in (("k8sztdallowedrepositories", "allowed-repositories"), ("k8sztdimagedigest", "image-digest"), ("k8sztdnaming", "naming"), ("k8sztdverifiedimages", "verified-images")):
    spec = get(kind, f"ztd-{file}")["spec"]
    want = yaml.safe_load(open(f"deployment/admission/constraints/{file}.yaml"))["spec"]
    if file == "allowed-repositories":
        want["parameters"]["repositories"] = a["admissionProvider"]["trust"]["repositories"]
        for s in (spec, want):      # an empty allow-list and none are the same
            if not s["parameters"].get("allowedDigests"):
                s["parameters"].pop("allowedDigests", None)
    judge(spec == want, f"constraint ztd-{file}: the committed one" + (", with the zone file's repository" if "repositories" in file else ""), json.dumps(spec))
    constraints[f"ztd-{file}"] = spec
hooks = [{k: w.get(k) for k in ("name", "failurePolicy", "namespaceSelector", "rules", "timeoutSeconds")}
         for w in get("validatingwebhookconfiguration", "gatekeeper-validating-webhook-configuration")["webhooks"]]
write("policy.json", {"trustedKeySha256": live, "trustedKeyFile": KEY, "repositories": policy["repositories"], "allowedDigests": policy.get("allowedDigests", []),
                      "providerImage": provider["spec"]["template"]["spec"]["containers"][0]["image"], "constraints": constraints, "webhooks": hooks})

say("== The zone file as committed: the data plane and the management plane are outside")


def zone_namespaces(zone, enforce):
    text = run("helm", "template", "ztd", "deployment/helm/ztd", "-f", zone, "--set", f"admission.enforceDataPlane={'true' if enforce else 'false'}",
               "-s", "templates/namespaces.yaml").stdout
    run("kubectl", "apply", "-f", "-", text=text)
    return [d["metadata"]["name"] for d in yaml.safe_load_all(text) if d]


def labelled():
    return sorted(n["metadata"]["name"] for n in get("namespaces", "-l", f"{LABEL}=true")["items"])


pool = yaml.safe_load(open("deployment/helm/admission-pool/values.yaml"))["namespaces"]
zone_namespaces(ZONE_A, False)
judge(labelled() == sorted(pool), f"under the policy: {', '.join(labelled())}, and no other namespace")


def outside(ns, name):
    created, answer, n = submit(workload("Deployment", name, ns, UNSIGNED, "unsigned"))
    ok, st = running(ns, name, UNSIGNED) if created else (False, answer)
    judge(ok, f"{ns}, outside the policy: the unsigned image is admitted and runs", json.dumps(st))
    row(f"{ns} (outside)", "Deployment", "unsigned", "admitted", n, "Running" if ok else "not running")
    states.append({"namespace": ns, "kind": "Deployment", "role": "unsigned", **(st if isinstance(st, dict) else {"answer": st})})


outside("ztd-data", "ztd-before-the-switch")
outside("ztd-mgmt", "ztd-outside-before")

say("== The release's images and the zone files' images, as the policy answers for each (server-side dry run)")


def pinned(node):
    if isinstance(node, dict):
        if str(node.get("digest", "")).startswith("sha256:") and node.get("repository"):
            yield f"{node['repository']}@{node['digest']}"
        for v in node.values():
            yield from pinned(v)
    elif isinstance(node, list):
        for v in node:
            yield from pinned(v)
    elif isinstance(node, str) and re.fullmatch(r"\S+/\S+@sha256:[0-9a-f]{64}", node):
        yield node


asked = [("release v0.1.0-rc.5", i) for i in images.values()]
for z, doc in zones.items():
    asked += [(os.path.basename(z), i) for i in dict.fromkeys(pinned(doc))
              if not i.endswith("@sha256:" + "0" * 64)]       # a digest of zeros stands for an image not recorded yet
answers = {}
table = []
for source, image in asked:
    if image not in answers:
        created, answer, n = submit(workload("Pod", "ztd-dry-run", pool[0], image, "dry-run"), dry=True)
        answers[image] = ("admitted" if created else ",".join(codes(answer)) or "refused", n)
    table.append([source, image, *map(str, answers[image])])
with open(f"{out}/images.tsv", "w") as f:
    f.write("source\timage\tanswer\trequests\n" + "".join("\t".join(t) + "\n" for t in table))
for source in dict.fromkeys(s for s, _ in asked):
    mine = [t for t in table if t[0] == source]
    bad = [f"{t[1].split('@')[0].rsplit('/', 1)[1]} {t[2]}" for t in mine if t[2] != "admitted"]
    text = f"{source}: {len(mine) - len(bad)} of {len(mine)} images admitted"
    if source.startswith("release"):
        judge(not bad, text, "; ".join(bad))
    else:
        say(f"NOTE  {text}" + (f"; not: {'; '.join(bad)}" if bad else ""))     # what the files pin is read here, not judged

say("== The data plane under the policy: the zone file's switch, admission.enforceDataPlane")
tenants = [e["name"] for e in zones[ZONE_A]["planes"]["extra"] if e.get("tenant")]
zone_namespaces(ZONE_A, True)
# Zone B's ztd-m3-b: its label is set on the zone, not by the zone file (docs/environments/zone-window.md).
run("kubectl", "apply", "-f", "-", text=json.dumps({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "ztd-m3-b", "labels": {
    LABEL: "true", "istio-injection": "enabled", "ztd.facis.io/plane": "m3"}}}))
scopes = [*pool, "ztd-data", *tenants, "ztd-m3-b"]
judge(labelled() == sorted(scopes), f"under the policy now: {', '.join(labelled())}")
for ns in scopes:       # the label reaches the API server's and Gatekeeper's caches; a tag is refused without the provider
    for _ in range(30):
        if not submit(workload("Pod", "ztd-dry-run", ns, f"{trusted}/fixtures/app:none", "dry-run"), dry=True)[0]:
            break
        time.sleep(1)
    else:
        judge(False, f"{ns}: the policy does not answer")

old = pods("ztd-data", "ztd-before-the-switch")[0]["metadata"]
judge(state(pods("ztd-data", "ztd-before-the-switch")[0])["phase"] == "Running", "ztd-data: the unsigned pod that was there before the switch goes on running")
switched = now()
run("kubectl", "delete", "pod", old["name"], "-n", "ztd-data", "--wait=true")


def event(ns, kind, name, seconds):
    """The first warning on the object that says ADM-UNSIGNED; verifier time-outs before it are passed over."""
    for _ in range(seconds // 2):
        for e in get("events", "-n", ns, "--field-selector", f"involvedObject.kind={kind},type=Warning")["items"]:
            if e["involvedObject"]["name"].startswith(name) and "ADM-UNSIGNED" in e["message"]:
                return e["reason"], e["message"]
        time.sleep(2)
    return None, ""


reason, message = event("ztd-data", "ReplicaSet", "ztd-before-the-switch", 120)
left = pods("ztd-data", "ztd-before-the-switch")
judge(reason == "FailedCreate" and refused(message, UNSIGNED) and not left, "ztd-data: once that pod is deleted, its replacement is refused", f"{reason} {message} {len(left)}")
refusals.append(["ztd-data", "Deployment's new pod", message])

for ns in scopes:
    say(f"== {ns}")
    admitted = []
    for kind in KINDS:
        for role in IMAGE:
            name = f"ztd-{role}-{kind.lower()}"
            obj = workload(kind, name, ns, IMAGE[role], role)
            created, answer, n = submit(obj)
            if role != "unsigned":
                if judge(created, f"{ns} {kind} {role}: admitted", answer):
                    admitted.append((kind, role, name, n))
            elif kind != "CronJob":
                time.sleep(1)
                ok = not created and refused(answer, UNSIGNED) and absent(kind, ns, name)
                judge(ok, f"{ns} {kind} unsigned: refused with ADM-UNSIGNED; no {kind} and no pod", answer)
                row(ns, kind, role, "refused ADM-UNSIGNED" if ok else "UNEXPECTED", n, "no object, no pod")
                refusals.append([ns, kind, answer])
            else:
                # The policy names the Job, not the CronJob: the schedule is stored, and the Job it makes is refused.
                judge(created, f"{ns} CronJob unsigned: the schedule itself is stored", answer)
    for kind, role, name, n in admitted:
        ok, st = running(ns, name, IMAGE[role])
        judge(ok, f"{ns} {kind} {role}: its pod is Running and Ready on the submitted digest", json.dumps(st))
        row(ns, kind, role, "admitted", n, "Running, Ready" if ok else "not running")
        states.append({"namespace": ns, "kind": kind, "role": role, "name": name, **(st or {})})
    reason, message = event(ns, "CronJob", "ztd-unsigned-cronjob", 240)
    jobs = [j for j in get("jobs", "-n", ns)["items"] if j["metadata"]["labels"].get(ROLE) == "unsigned"]
    ok = reason == "FailedCreate" and refused(message, UNSIGNED) and not jobs and not pods(ns, "ztd-unsigned-cronjob")
    judge(ok, f"{ns} CronJob unsigned: the Job it makes is refused with ADM-UNSIGNED; no Job and no pod", f"{reason} {message} {len(jobs)}")
    row(ns, "CronJob", "unsigned", "stored; its Job refused ADM-UNSIGNED" if ok else "UNEXPECTED", "-", "no Job, no pod")
    refusals.append([ns, "Job of a CronJob", message])
    # Read again at the end of the namespace: a pod that only passed through Running does not count.
    again = [s for s in states if s["namespace"] == ns and s.get("name")]
    for s in again:
        s["atTheEnd"] = [state(p) for p in pods(ns, s["name"]) if p["metadata"]["uid"] == s["uid"]]
    bad = [s["name"] for s in again if not s["atTheEnd"] or s["atTheEnd"][0]["phase"] != "Running" or s["atTheEnd"][0]["restarts"] != 0]
    judge(not bad and len(again) == 2 * len(KINDS), f"{ns}: the {len(again)} pods of signed images still Running at the end, none restarted", " ".join(bad))
    run("kubectl", "delete", "cronjob,job,deployment,statefulset,daemonset,pod", "-n", ns, "-l", ROLE, "--wait=true", "--timeout=120s")

say("== The injected mesh proxies, which this cluster does not have (server-side dry run)")


def with_proxy(ns, image):
    obj = workload("Pod", "ztd-meshed", ns, RELEASE, "dry-run")
    obj["spec"]["initContainers"] = [{"name": "istio-proxy", "image": image, "restartPolicy": "Always", "securityContext": obj["spec"]["containers"][0]["securityContext"]}]
    created, answer, n = submit(obj, dry=True)
    return "admitted" if created else ",".join(codes(answer)), answer, n


upstream = re.search(r"image: (docker\.io/istio/proxyv2@sha256:[0-9a-f]{64})", open("deployment/helm/values/istiod.yaml").read()).group(1)
own = zones[ZONE_B]["mesh"]["namespaceProxyImages"]["ztd-m3-b"]
verdict, answer, n = with_proxy("ztd-m3-b", own)
judge(verdict == "admitted", "ztd-m3-b: the release image with the namespace's own proxy runtime is admitted", answer)
row("ztd-m3-b", "Pod, dry run", "release + the zone's proxy runtime", verdict, n, "-")
verdict, answer, n = with_proxy("ztd-data", upstream)
say(f"NOTE  ztd-data: the release image with the mesh's upstream proxy, under the zone file's empty allow list: {verdict}")
row("ztd-data", "Pod, dry run", "release + the upstream proxy", verdict, n, "-")
refusals.append(["ztd-data", "Pod with the upstream proxy (dry run)", answer])

say("== Outside again, with the policy on everywhere else")
outside("ztd-mgmt", "ztd-outside-after")
time.sleep(5)
alive = watch.poll() is None
watch.terminate()
seen = {}
for w in watched.values():
    seen.setdefault(w["namespace"], []).append(w["pod"])
write("unsigned-pods.json", {"switchedAt": switched, "pods": list(watched.values())})
early = [w["pod"] for w in watched.values() if w["namespace"] in scopes and w["firstSeen"] > switched]
judge(alive and any("ztd-outside-after" in p for p in seen.get("ztd-mgmt", [])) and sorted(seen) == ["ztd-data", "ztd-mgmt"] and not early and len(seen["ztd-data"]) == 1,
      "the watch over the whole run saw the pods of unsigned workloads outside the policy, and none in a namespace under it", json.dumps(seen))

with open(f"{out}/results.tsv", "w") as f:
    f.write("namespace\tkind\timage\tanswer\trequests\tresult\n" + "".join("\t".join(r) + "\n" for r in rows))
with open(f"{out}/refusals.txt", "w") as f:
    f.write("".join(f"# {ns} {what}\n{answer}\n\n" for ns, what, answer in refusals))
write("pods.json", states)
environment.update(finishedAt=now(), images=IMAGE, checks=sum(1 for l in open(f"{out}/verdict.txt") if l[:4] in ("PASS", "FAIL")), failures=failures)
write("environment.json", environment)
say(f"{'PASS' if not failures else 'FAIL'}: {environment['checks']} checks, {failures} failed, {environment['startedAt']} to {environment['finishedAt']}")
sys.exit(bool(failures))
