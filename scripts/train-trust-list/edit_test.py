#!/usr/bin/env python3
"""Cases for edit.py: each IF-06 issuer operation, and each refusal with the file left as it was.
Run: python3 scripts/train-trust-list/edit_test.py (standard library only)."""
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
EDIT = os.path.join(HERE, "edit.py")
SOURCE = os.path.join(HERE, "..", "..", "deployment", "train", "trust-lists", "facis-ztd.local.json")
FW = "facis-ztd.local"
NEW = {"id": "issuer-c", "name": "Participant credential issuer of zone c",
       "serviceTypeIdentifier": "did:web:issuer-c.facis-ztd.local", "credentialTypes": ["ParticipantCredential"], "zone": "a"}
failures = 0


def run(tmp, payload, target=FW, kind="issuer"):
    change = os.path.join(tmp, "change.json")
    with open(change, "w", encoding="utf-8") as f:
        json.dump({"change_id": "00000000-0000-4000-8000-000000000030", "kind": kind, "target": target, "payload": payload,
                   "phase": "validated", "requested_by": "demo-operator"}, f)
    return subprocess.run([sys.executable, EDIT, "apply", "--change", change, "--dir", os.path.join(tmp, "lists")],
                          capture_output=True, text=True)


def case(name, payload, want, check=None, target=FW, kind="issuer", setup=None):
    global failures
    with tempfile.TemporaryDirectory() as tmp:
        os.makedirs(os.path.join(tmp, "lists"))
        path = os.path.join(tmp, "lists", f"{FW}.json")
        shutil.copy(SOURCE, path)
        if setup:
            setup(tmp)
        before = open(path, encoding="utf-8").read()
        res = run(tmp, payload, target, kind)
        after = open(path, encoding="utf-8").read()
        ok = res.returncode == want
        if ok and want != 0:
            ok = before == after
        if ok and want == 0:
            valid = subprocess.run([sys.executable, os.path.join(HERE, "desired_state.py"), "validate", path], capture_output=True)
            ok = valid.returncode == 0 and (check is None or check(json.loads(after), res.stdout))
        print(f"{'PASS' if ok else 'FAIL'}  {name}" + ("" if ok else f" (exit {res.returncode}: {res.stderr.strip()})"))
        failures += 0 if ok else 1


def issuer(doc, iid):
    return next((i for i in doc["issuers"] if i["id"] == iid), None)


case("add appends the issuer and says so", {"operation": "add", "issuer": NEW}, 0,
     lambda d, out: issuer(d, "issuer-c") == NEW and "issuer-c" in out)
case("update replaces the issuer whole", {"operation": "update", "issuer": {"id": "issuer-a", "name": "Renamed", "serviceTypeIdentifier": "did:web:issuer-a.facis-ztd.local"}}, 0,
     lambda d, out: issuer(d, "issuer-a") == {"id": "issuer-a", "name": "Renamed", "serviceTypeIdentifier": "did:web:issuer-a.facis-ztd.local"})
case("suspend marks the issuer and keeps its other fields", {"operation": "suspend", "issuer": {"id": "issuer-b"}}, 0,
     lambda d, out: issuer(d, "issuer-b")["status"] == "suspended" and issuer(d, "issuer-b")["zone"] == "b")
case("remove deletes the issuer", {"operation": "remove", "issuer": {"id": "issuer-a"}}, 0,
     lambda d, out: issuer(d, "issuer-a") is None and issuer(d, "issuer-b") is not None)
case("add of an existing id is refused", {"operation": "add", "issuer": {**NEW, "id": "issuer-a"}}, 2)
case("add of a lookup key another issuer holds is refused", {"operation": "add", "issuer": {**NEW, "serviceTypeIdentifier": "did:web:issuer-a.facis-ztd.local"}}, 2)
case("update onto another issuer's lookup key is refused", {"operation": "update", "issuer": {"id": "issuer-a", "name": "A", "serviceTypeIdentifier": "did:web:issuer-b.facis-ztd.local"}}, 2)
case("update naming an undeclared zone is refused", {"operation": "update", "issuer": {"id": "issuer-a", "name": "A", "serviceTypeIdentifier": "did:web:issuer-a.facis-ztd.local", "zone": "c"}}, 2)
case("update of an unknown id is refused", {"operation": "update", "issuer": {**NEW}}, 2)
case("an update that changes nothing is refused as no change", {"operation": "update", "issuer": json.load(open(SOURCE))["issuers"][0]}, 3)
case("suspend of a suspended issuer is refused as no change", {"operation": "suspend", "issuer": {"id": "issuer-b"}}, 3,
     setup=lambda tmp: run(tmp, {"operation": "suspend", "issuer": {"id": "issuer-b"}}))
case("remove of an unknown id is refused", {"operation": "remove", "issuer": {"id": "issuer-z"}}, 2)
case("remove carrying more than the id is refused", {"operation": "remove", "issuer": {"id": "issuer-a", "name": "x"}}, 2)
case("an issuer the contract refuses (blank name) is refused", {"operation": "add", "issuer": {**NEW, "name": "  "}}, 2)
case("an unknown operation is refused", {"operation": "rename", "issuer": {"id": "issuer-a"}}, 2)
case("a target outside the framework grammar is refused", {"operation": "remove", "issuer": {"id": "issuer-a"}}, 2, target="../facis-ztd.local")
case("a target without a file is refused", {"operation": "remove", "issuer": {"id": "issuer-a"}}, 2, target="other.example")
case("a file whose framework is not the target is refused", {"operation": "remove", "issuer": {"id": "issuer-a"}}, 2, target="other.example",
     setup=lambda tmp: shutil.copy(SOURCE, os.path.join(tmp, "lists", "other.example.json")))
case("a change of another kind is refused", {"zone": "zone-a"}, 2, kind="trust-zone")


def source(text):
    """setup: the framework file holds TEXT instead of the repository's file."""
    def write(tmp):
        with open(os.path.join(tmp, "lists", f"{FW}.json"), "w", encoding="utf-8") as f:
            f.write(text)
    return write


def broken(**over):
    doc = json.load(open(SOURCE))
    doc["issuers"][0].update(over.get("issuer", {}))
    doc.update(over.get("top", {}))
    return json.dumps(doc, indent=2) + "\n"


def outside_link(tmp):
    """setup: the framework file is a symbolic link to a valid file outside --dir."""
    outside = os.path.join(tmp, "outside.json")
    shutil.copy(SOURCE, outside)
    path = os.path.join(tmp, "lists", f"{FW}.json")
    os.remove(path)
    os.symlink(outside, path)


REMOVE_A = {"operation": "remove", "issuer": {"id": "issuer-a"}}
case("a source file that is not JSON is refused", REMOVE_A, 2, setup=source("{"))
case("a source file that is not an object is refused", REMOVE_A, 2, setup=source("[]"))
case("a source file without issuers is refused", REMOVE_A, 2, setup=source(json.dumps({"schemaVersion": 1, "framework": FW})))
case("a no-op against a source the contract refuses is refused, not reported as no change",
     {"operation": "update", "issuer": json.load(open(SOURCE))["issuers"][0]}, 2, setup=source(broken(top={"operator": "  "})))
case("a repair of a source the contract refuses is refused",
     {"operation": "update", "issuer": {"id": "issuer-a", "name": "Fixed", "serviceTypeIdentifier": "did:web:issuer-a.facis-ztd.local"}}, 2,
     setup=source(broken(issuer={"name": "  "})))
case("a framework file that is a symbolic link is refused", REMOVE_A, 2, setup=outside_link)
for label, field, value in [("a byte order mark as name", "name", "\ufeff"), ("a next-line character in serviceName", "serviceName", "a\u0085b"),
                            ("a control character in supplyPoint", "supplyPoint", "https://a.test/\u0000"),
                            ("a non-ASCII informationUri", "informationUri", "https://a.test/\u00e9")]:
    case(f"{label} is refused", {"operation": "add", "issuer": {**NEW, field: value}}, 2)
print("\nall checks passed" if failures == 0 else f"\n{failures} check(s) failed")
sys.exit(1 if failures else 0)
