#!/usr/bin/env python3
"""Publish Pankratis ARGOSPK1 candidates from pinned, existing legacy releases.

No Pankritis signing keys or new PAT. GitHub Actions owns release and pointer writes.
Never modify legacy releases or catalogs. A request is the explicit promotion input.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
import urllib.request
import urllib.error

REPO = "ant0nX/argos-distribution"
NS = Path("pankratis/signatures")
NAME = "argos-signatures-argdom3.bin"
MANIFEST = "release-manifest.json"
SUMS = "SHA256SUMS.txt"
MAX = 16 * 1024 * 1024
VERSION = re.compile(r"[0-9]{4}\.[0-9]{2}\.[0-9]{2}\.[0-9]+-b[0-9]+\Z")
HEX = re.compile(r"[0-9a-f]{64}\Z")
SCHEMA = "ARGOS-GITHUB-SIGNATURE-RELEASE-2"
COMPAT = "pankratis-argospk1-argdom3-app-ips-v1"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encode(obj):
    return (json.dumps(obj, sort_keys=True, indent=2) + "\n").encode()


def decode(raw):
    def pairs(items):
        result = {}
        for k, v in items:
            require(k not in result, "duplicate JSON key")
            result[k] = v
        return result
    return json.loads(raw, object_pairs_hook=pairs)


def download(tag, name, limit, attempts=8):
    url = f"https://github.com/{REPO}/releases/download/{tag}/{name}"
    for i in range(attempts):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "pankratis-candidate-distribution", "Cache-Control": "no-cache"})
            with urllib.request.urlopen(req, timeout=60) as response:
                require(response.geturl().startswith("https://"), "non-HTTPS redirect")
                raw = response.read(limit + 1)
            require(0 < len(raw) <= limit, "download size limit")
            return raw
        except (urllib.error.URLError, TimeoutError):
            if i + 1 == attempts:
                raise
            time.sleep(min(i + 1, 5))


def prepare(version, request, fetch=download):
    require(VERSION.fullmatch(version), "invalid version-build")
    v, b = version.rsplit("-b", 1)
    legacy = "signatures-v" + version
    tag = "pankratis-signatures-v" + version
    require(set(request) == {"schema", "product", "channel", "version_build", "source_tag", "manifest_sha256", "artifact_sha256", "artifact_bytes"}, "unexpected request fields")
    require(request["schema"] == "pankratis-candidate-publish-request-v1"
            and request["product"] == "argos-pankratis" and request["channel"] == "candidate"
            and request["version_build"] == version and request["source_tag"] == legacy, "foreign or invalid request")
    require(HEX.fullmatch(request["manifest_sha256"]) and HEX.fullmatch(request["artifact_sha256"])
            and type(request["artifact_bytes"]) is int and 12 < request["artifact_bytes"] <= MAX, "invalid request pins")
    raw = fetch(legacy, MANIFEST, 65536)
    require(sha(raw) == request["manifest_sha256"], "legacy manifest hash mismatch")
    m = decode(raw)
    require(m.get("schema") == "ARGOS-GITHUB-SIGNATURE-RELEASE-1" and m.get("repository") == REPO
            and m.get("tag") == legacy and m.get("version") == v and type(m.get("build_number")) is int
            and str(m["build_number"]) == b and m.get("container_format") == "ARGOSPK1"
            and m.get("domains_format") == "ARGDOM3" and m.get("runtime_rules_format") == "APP_RULE_V1,IPS_RULE_V1"
            and m.get("signed") is False and m.get("production_importable") is False
            and m.get("product", "argos-pankratis") == "argos-pankratis", "unsupported legacy candidate")
    require(set(m["assets"]) == {NAME}, "unexpected legacy runtime assets")
    a = m["assets"][NAME]
    require(a["sha256"] == request["artifact_sha256"] and a["bytes"] == request["artifact_bytes"], "legacy manifest/request mismatch")
    blob = fetch(legacy, NAME, MAX)
    require(len(blob) == a["bytes"] and sha(blob) == a["sha256"] and blob.startswith(b"ARGOSPK1"), "invalid legacy bundle")
    m.update(schema=SCHEMA, product="argos-pankratis", channel="candidate",
             artifact_type="unified_runtime_signatures", compatibility=COMPAT, tag=tag,
             github_release_url=f"https://github.com/{REPO}/releases/tag/{tag}")
    manifest = encode(m)
    return tag, {NAME: blob, MANIFEST: manifest,
                 SUMS: (sha(blob) + "  " + NAME + "\n" + sha(manifest) + "  " + MANIFEST + "\n").encode()}


def gh(*args, data=None):
    cmd = ["gh", "api", *args]
    if data is not None:
        cmd.extend(["--input", "-"])
    out = subprocess.check_output(cmd, input=data)
    return decode(out) if out else None


def releases():
    return [r for page in gh("--paginate", "--slurp", f"repos/{REPO}/releases?per_page=100") for r in page]


def validate_release(r, tag):
    require(r["tag_name"] == tag and r.get("prerelease") is True, "unexpected release contract")


def version_tuple(tag):
    prefix = "pankratis-signatures-v"
    require(tag.startswith(prefix) and VERSION.fullmatch(tag[len(prefix):]), "invalid Pankratis tag")
    v, b = tag[len(prefix):].rsplit("-b", 1)
    return (*map(int, v.split(".")), int(b))


def validate_pointer(existing, new):
    require(existing.get("schema") == SCHEMA and existing.get("product") == "argos-pankratis"
            and existing.get("channel") == "candidate" and existing.get("compatibility") == COMPAT
            and existing.get("artifact_type") == "unified_runtime_signatures", "foreign existing pointer")
    old_v, new_v = version_tuple(existing["tag"]), version_tuple(new["tag"])
    require(old_v <= new_v, "refusing latest rollback")
    require(old_v != new_v or existing == new, "immutable pointer drift")


def git(*args):
    subprocess.run(["git", *args], check=True)


def publish(version, request_raw, tag, assets):
    require(os.environ.get("GITHUB_REPOSITORY") == REPO and os.environ.get("GITHUB_REF") == "refs/heads/main"
            and os.environ.get("GITHUB_ACTIONS") == "true" and bool(os.environ.get("GH_TOKEN")), "not authorized GitHub Actions main execution")
    matches = [r for r in releases() if r["tag_name"] == tag]
    require(len(matches) <= 1, "duplicate release")
    if matches:
        r = matches[0]
    else:
        r = gh("-X", "POST", f"repos/{REPO}/releases", data=encode({
            "tag_name": tag, "target_commitish": os.environ["GITHUB_SHA"], "name": "Argos Pankratis Signatures " + version,
            "body": "Unsigned Pankratis OpenWrt ARGOSPK1 runtime candidate; SHA256 integrity only; no deployment.",
            "draft": True, "prerelease": True, "make_latest": "false"}))
    validate_release(r, tag)
    rid = r["id"]
    existing = {a["name"]: a for a in gh(f"repos/{REPO}/releases/{rid}/assets?per_page=100")}
    require(set(existing) <= set(assets), "unexpected existing release asset")
    with tempfile.TemporaryDirectory() as tmp:
        for name, raw in assets.items():
            a = existing.get(name)
            if a:
                require(a.get("digest") == "sha256:" + sha(raw) and a["size"] == len(raw) and a["state"] == "uploaded", "immutable asset drift: " + name)
            else:
                require(r["draft"], "refusing to alter a published release")
                p = Path(tmp) / name
                p.write_bytes(raw)
                subprocess.run(["gh", "api", "-X", "POST", f"https://uploads.github.com/repos/{REPO}/releases/{rid}/assets?name={name}",
                                "-H", "Content-Type: application/octet-stream", "--input", str(p)], check=True, stdout=subprocess.DEVNULL)
    r = gh(f"repos/{REPO}/releases/{rid}")
    validate_release(r, tag)
    remote = {a["name"]: a for a in r["assets"]}
    require(set(remote) == set(assets), "remote asset set mismatch")
    for name, raw in assets.items():
        a = remote[name]
        require(a.get("digest") == "sha256:" + sha(raw) and a["size"] == len(raw) and a["state"] == "uploaded", "remote integrity mismatch")
    if r["draft"]:
        r = gh("-X", "PATCH", f"repos/{REPO}/releases/{rid}", data=encode({"draft": False, "prerelease": True, "make_latest": "false"}))
    validate_release(r, tag)
    require(not r["draft"], "release still draft")
    for name, raw in assets.items():
        require(download(tag, name, MAX if name == NAME else 65536) == raw, "public asset mismatch: " + name)
        print("PUBLIC_DOWNLOAD_PASS", name, len(raw), sha(raw), flush=True)
    # Rebase pointer commit on current main without force; only one path is staged.
    git("fetch", "origin", "main")
    git("checkout", "-B", "pankratis-latest-pointer", "origin/main")
    require((NS / "publish-requests" / (version + ".json")).read_bytes() == request_raw, "request changed during publication")
    latest = NS / "latest.json"
    if latest.exists():
        validate_pointer(decode(latest.read_bytes()), decode(assets[MANIFEST]))
        if decode(latest.read_bytes()) == decode(assets[MANIFEST]):
            require(latest.read_bytes() == assets[MANIFEST], "immutable pointer bytes drift")
    latest.write_bytes(assets[MANIFEST])
    git("config", "user.name", "github-actions[bot]")
    git("config", "user.email", "41898282+github-actions[bot]@users.noreply.github.com")
    git("add", str(latest))
    changed = subprocess.check_output(["git", "diff", "--cached", "--name-only"], text=True).splitlines()
    require(changed in ([], [str(latest)]), "unexpected staged paths")
    if changed:
        git("commit", "-m", "pankratis: advance candidate discovery to " + version)
        git("push", "origin", "HEAD:main")
    url = f"https://raw.githubusercontent.com/{REPO}/main/{latest}"
    for attempt in range(10):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"Cache-Control": "no-cache", "User-Agent": "pankratis-distribution-audit"}), timeout=30) as f:
                if f.read(65537) == assets[MANIFEST]:
                    print("PANKRATIS_PUBLIC_LATEST_PASS", version, sha(assets[MANIFEST]), flush=True)
                    return
        except urllib.error.URLError:
            pass
        time.sleep(attempt + 1)
    raise ValueError("public latest verification failed")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--request-version", required=True)
    p.add_argument("--publish", action="store_true")
    a = p.parse_args()
    require(VERSION.fullmatch(a.request_version), "invalid version-build")
    raw = (NS / "publish-requests" / (a.request_version + ".json")).read_bytes()
    tag, assets = prepare(a.request_version, decode(raw))
    print("PANKRATIS_CANDIDATE_PREPARE_PASS", tag, sha(assets[NAME]), sha(assets[MANIFEST]), flush=True)
    if a.publish:
        publish(a.request_version, raw, tag, assets)


if __name__ == "__main__":
    main()
