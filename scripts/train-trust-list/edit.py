#!/usr/bin/env python3
"""Applies one IF-06 `issuer` change to the trust-list file of its framework: the edit a pull request
carries (docs/contracts/if06-config-change.v1.schema.json, $defs/issuerChange). The reconciler then
makes the trust list follow the file; this tool never calls the TSPA.

  edit.py apply --change CHANGE.json --dir DIR     edit DIR/<target>.json in place; print the change in words

  add      the issuer is new: neither its id nor its lookup key is in the file
  update   the issuer replaces the one with the same id, whole (no partial patch)
  suspend  the issuer with that id gets status suspended; every other field is kept
  remove   the issuer with that id leaves the file

The target is the framework. It must match the framework grammar of the trust-list contract and
name a regular file DIR/<target>.json (not a symbolic link, resolving inside DIR) whose own
`framework` is the target. The file must pass desired_state.py validate (the contract plus unique ids
and lookup keys and declared zones) before the edit, so a broken file is refused rather than
repaired, and the edited file must pass it again before it is written. Exit 0 when the file changed, 2 when the change or the file is
refused (nothing written), 3 when the change would leave the file as it is (nothing written).
Standard library only.
"""
import json
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
DESIRED_STATE = os.path.join(HERE, "desired_state.py")
FRAMEWORK = re.compile(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*")
ISSUER_ID = re.compile(r"[a-z][a-z0-9-]{0,62}")
OPERATIONS = ("add", "update", "suspend", "remove")


def refuse(code, msg):
    print(f"edit: {msg}", file=sys.stderr)
    sys.exit(code)


def dump(value, indent=0):
    """The layout of the files in deployment/train/trust-lists: objects of scalars and arrays of
    scalars on one line, everything else one member per line, two spaces per level."""
    def scalar(v):
        return not isinstance(v, (dict, list))
    if isinstance(value, list) and all(scalar(v) for v in value):
        return "[" + ", ".join(json.dumps(v, ensure_ascii=False) for v in value) + "]"
    if isinstance(value, dict) and indent > 2 and all(scalar(v) for v in value.values()):
        return "{ " + ", ".join(f"{json.dumps(k)}: {json.dumps(v, ensure_ascii=False)}" for k, v in value.items()) + " }"
    pad, inner = " " * indent, " " * (indent + 2)
    if isinstance(value, list):
        return "[\n" + ",\n".join(inner + dump(v, indent + 2) for v in value) + "\n" + pad + "]"
    if isinstance(value, dict):
        return "{\n" + ",\n".join(f"{inner}{json.dumps(k)}: {dump(v, indent + 2)}" for k, v in value.items()) + "\n" + pad + "}"
    return json.dumps(value, ensure_ascii=False)


def edit(desired, operation, issuer):
    issuers = desired["issuers"]
    ids = [i["id"] for i in issuers]
    if operation == "add":
        if issuer["id"] in ids:
            refuse(2, f"add: issuer {issuer['id']} is already in the file")
        if any(i["serviceTypeIdentifier"] == issuer.get("serviceTypeIdentifier") for i in issuers):
            refuse(2, f"add: lookup key {issuer.get('serviceTypeIdentifier')} already belongs to another issuer")
        issuers.append(issuer)
        return
    if issuer["id"] not in ids:
        refuse(2, f"{operation}: issuer {issuer['id']} is not in the file")
    at = ids.index(issuer["id"])
    if operation == "update":
        issuers[at] = issuer
    elif operation == "suspend":
        issuers[at] = {**issuers[at], "status": "suspended"}
    else:
        del issuers[at]


def main(argv):
    if len(argv) != 5 or argv[0] != "apply" or argv[1] != "--change" or argv[3] != "--dir":
        refuse(2, "usage: edit.py apply --change CHANGE.json --dir DIR")
    try:
        change = json.load(open(argv[2], encoding="utf-8"))
    except (OSError, ValueError) as err:
        refuse(2, f"change unreadable: {err}")
    if not isinstance(change, dict) or change.get("kind") != "issuer":
        refuse(2, "not an IF-06 issuer change")
    target, payload = change.get("target"), change.get("payload")
    if not isinstance(target, str) or not FRAMEWORK.fullmatch(target):
        refuse(2, "target is not a framework name")
    if not isinstance(payload, dict) or set(payload) != {"operation", "issuer"} or payload["operation"] not in OPERATIONS:
        refuse(2, "payload must be {operation: add|update|suspend|remove, issuer}")
    operation, issuer = payload["operation"], payload["issuer"]
    if not isinstance(issuer, dict) or not isinstance(issuer.get("id"), str) or not ISSUER_ID.fullmatch(issuer["id"]):
        refuse(2, "issuer.id is missing or malformed")
    if operation in ("suspend", "remove") and set(issuer) != {"id"}:
        refuse(2, f"{operation}: the issuer carries its id only")

    base = os.path.realpath(argv[4])
    path = os.path.join(argv[4], f"{target}.json")
    if os.path.islink(path) or not os.path.isfile(path) or os.path.dirname(os.path.realpath(path)) != base:
        refuse(2, f"no regular trust-list file for framework {target} in {argv[4]}")
    check = subprocess.run([sys.executable, DESIRED_STATE, "validate", path], capture_output=True, text=True)
    if check.returncode != 0:
        refuse(2, f"the file is refused before the edit: {check.stderr.strip()}")
    old_text = open(path, encoding="utf-8").read()
    desired = json.loads(old_text)
    if desired.get("framework") != target:
        refuse(2, f"{path} declares framework {desired.get('framework')!r}, not {target!r}")
    edit(desired, operation, issuer)
    new_text = dump(desired) + "\n"
    if json.loads(new_text) == json.loads(old_text):
        refuse(3, f"{operation} of {issuer['id']} leaves the file as it is")

    with tempfile.TemporaryDirectory() as tmp:
        old_file, new_file = os.path.join(tmp, "old.json"), os.path.join(tmp, f"{target}.json")
        open(old_file, "w", encoding="utf-8").write(old_text)
        open(new_file, "w", encoding="utf-8").write(new_text)
        check = subprocess.run([sys.executable, DESIRED_STATE, "validate", new_file], capture_output=True, text=True)
        if check.returncode != 0:
            refuse(2, f"the edited file is refused: {check.stderr.strip()}")
        words = subprocess.run([sys.executable, DESIRED_STATE, "diff", old_file, new_file], capture_output=True, text=True)
        if words.returncode != 0:
            refuse(2, f"the change cannot be described: {words.stderr.strip()}")
    open(path, "w", encoding="utf-8").write(new_text)
    sys.stdout.write(words.stdout)


if __name__ == "__main__":
    main(sys.argv[1:])
