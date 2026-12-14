#!/usr/bin/env python3
"""Publish isolated Pankratis ARGOSPK1 candidates from approved requests.

Legacy B8 requests are unchanged. Signed seven-section requests use exact
protected-CI draft assets and independent public trust pins. GitHub Actions
owns final release and pointer writes; no signing key is used here.
"""
import argparse
import base64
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
SIGNED_COMPAT = "pankratis-argospk1-argdom3-app-ips-dnsfd2-v1"
SIGNED_FORMATS = {
    "ARGDOM3": (SIGNED_COMPAT, NAME),
    "ARGDOM4": ("pankratis-argospk1-argdom4-app-ips-dnsfd2-v1", "argos-signatures-argdom4.bin"),
}
SIGNED_COMPATS = tuple(c for c, _ in SIGNED_FORMATS.values())
SIGNED_REQUEST = "pankratis-signed-candidate-publish-request-v2"
SIGNATURE = NAME + ".minisig"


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



def read_signed_assets(tag):
    matches = [r for r in releases() if r["tag_name"] == tag]
    require(len(matches) == 1, "signed candidate draft missing or ambiguous")
    r = matches[0]
    validate_release(r, tag)
    rows = gh(f"repos/{REPO}/releases/{r['id']}/assets?per_page=100")
    names = {a["name"] for a in rows}
    choices = [name for _, name in SIGNED_FORMATS.values()
               if names == {name, name + ".minisig", MANIFEST, SUMS}]
    require(len(choices) == 1, "signed asset inventory mismatch")
    selected = choices[0]
    bounds = {selected: MAX, selected + ".minisig": 4096, MANIFEST: 65536, SUMS: 65536}
    require(len(rows) == len(bounds) and {a["name"] for a in rows} == set(bounds), "signed asset inventory mismatch")
    files = {}
    for a in rows:
        name = a["name"]
        require(type(a["size"]) is int and 0 < a["size"] <= bounds[name] and a["state"] == "uploaded", "signed asset bounds/state")
        raw = subprocess.check_output(["gh", "api", "-H", "Accept: application/octet-stream", f"repos/{REPO}/releases/assets/{a['id']}"])
        require(len(raw) == a["size"] and a.get("digest") == "sha256:" + sha(raw), "signed asset download mismatch")
        files[name] = raw
    return files


def verify_minisign(blob, signature, key, fingerprint):
    pub = base64.b64decode(key, validate=True)
    require(len(pub) == 42 and pub[:2] == b"Ed" and base64.b64encode(pub).decode() == key and sha(key.encode("ascii")) == fingerprint, "independent publisher pin mismatch")
    require(0 < len(signature) <= 4096 and b"\r" not in signature, "signature bounds")
    lines = signature.removesuffix(b"\n").split(b"\n")
    require(len(lines) == 4 and lines[0].startswith(b"untrusted comment: ") and lines[2].startswith(b"trusted comment: ") and lines[2].endswith(b"\tprehashed"), "W019 signature comment/format")
    first, second = (base64.b64decode(lines[i], validate=True) for i in (1, 3))
    require(len(first) == 74 and first[:2] == b"ED" and first[2:10] == pub[2:10] and len(second) == 64 and base64.b64encode(first) == lines[1] and base64.b64encode(second) == lines[3], "W019 signature algorithm/key")
    with tempfile.TemporaryDirectory() as d:
        binary, sig = Path(d) / NAME, Path(d) / SIGNATURE
        binary.write_bytes(blob); sig.write_bytes(signature)
        subprocess.run(["minisign", "-V", "-q", "-P", key, "-m", str(binary), "-x", str(sig)], check=True, stdout=subprocess.DEVNULL, stdin=subprocess.DEVNULL)


def prepare_signed(version, request, fetch=read_signed_assets, key=None, fingerprint=None):
    require(VERSION.fullmatch(version), "invalid version-build")
    v, b = version.rsplit("-b", 1)
    tag = "pankratis-signatures-v" + version
    require(set(request) == {"schema", "product", "channel", "version_build", "manifest_sha256", "artifact_sha256", "artifact_bytes", "signature_sha256", "signature_bytes", "publisher_fingerprint_sha256"}, "unexpected signed request fields")
    require(request["schema"] == SIGNED_REQUEST and request["product"] == "argos-pankratis" and request["channel"] == "candidate" and request["version_build"] == version, "invalid signed request identity")
    require(all(HEX.fullmatch(request[k]) for k in ("manifest_sha256", "artifact_sha256", "signature_sha256", "publisher_fingerprint_sha256")) and type(request["artifact_bytes"]) is int and 12 < request["artifact_bytes"] <= MAX and type(request["signature_bytes"]) is int and 0 < request["signature_bytes"] <= 4096, "invalid signed request pins")
    key = key if key is not None else os.environ.get("PANKRATIS_MINISIGN_PUBLIC_KEY", "")
    fingerprint = fingerprint if fingerprint is not None else os.environ.get("PANKRATIS_MINISIGN_FINGERPRINT", "")
    require(HEX.fullmatch(fingerprint) and fingerprint == request["publisher_fingerprint_sha256"], "publisher not independently enrolled")
    files = fetch(tag)
    require(MANIFEST in files and 0 < len(files[MANIFEST]) <= 65536, "signed manifest missing or oversized")
    m = decode(files[MANIFEST])
    require(m.get("domains_format") in SIGNED_FORMATS, "unsupported domains format")
    compat, name = SIGNED_FORMATS[m["domains_format"]]
    signature = name + ".minisig"
    require(set(files) == {name, signature, MANIFEST, SUMS}, "signed assets missing or unexpected")
    raw, sig, manifest = files[name], files[signature], files[MANIFEST]
    require(len(raw) == request["artifact_bytes"] and sha(raw) == request["artifact_sha256"] and len(sig) == request["signature_bytes"] and sha(sig) == request["signature_sha256"] and 0 < len(manifest) <= 65536 and sha(manifest) == request["manifest_sha256"], "signed request asset mismatch")
    verify_minisign(raw, sig, key, fingerprint)
    m = decode(manifest)
    require(all(m.get(k) == val for k, val in {"schema": SCHEMA, "repository": REPO, "product": "argos-pankratis", "channel": "candidate", "artifact_type": "unified_runtime_signatures", "compatibility": compat, "tag": tag, "version": v, "container_format": "ARGOSPK1", "domains_format": m["domains_format"], "runtime_rules_format": "APP_RULE_V1,IPS_RULE_V1", "dns_service_associations_format": "DNSFD2"}.items()) and type(m.get("build_number")) is int and str(m["build_number"]) == b and m.get("signed") is True and m.get("production_importable") is False, "signed manifest contract")
    require(m.get("publisher") == {"format": "minisign", "algorithm": "Ed25519-BLAKE2b-512", "fingerprint_sha256": fingerprint, "signature_asset": signature}, "signed manifest publisher mismatch")
    require(set(m["assets"]) == {name, signature} and all(m["assets"][n]["bytes"] == len(files[n]) and m["assets"][n]["sha256"] == sha(files[n]) for n in (name, signature)), "manifest asset mismatch")
    require(files[SUMS] == "".join(f"{sha(files[n])}  {n}\n" for n in (name, signature, MANIFEST)).encode(), "signed checksums mismatch")
    require(raw[:8] == b"ARGOSPK1", "signed container magic")
    size = int.from_bytes(raw[8:12], "little")
    require(0 < size <= 65536 and 12 + size < len(raw), "signed container header bounds")
    h = decode(raw[12:12+size])
    require(all(h.get(k) == val for k, val in {"format": "ARGOSPK1", "product": "argos-pankratis", "channel": "candidate", "compatibility": compat, "domains_format": m["domains_format"], "domains_fsst": True, "version": v, "revision": v, "build_number": int(b), "section_count": 7, "dns_service_associations_format": "DNSFD2", "dns_service_associations_role": "SERVICE_ASSOCIATION_NOT_APP_IDENTITY", "dns_service_associations_provenance_sha256": m.get("dns_service_associations_provenance_sha256")}.items()), "authenticated container identity mismatch")
    require(HEX.fullmatch(h["dns_service_associations_provenance_sha256"]) and [r["name"] for r in h["sections"]] == ["first-party-sqlite", "domains", "oui-light", "port-services", "application-rules", "ips-rules", "dns-service-associations"], "signed section layout")
    offset = 0
    for row in h["sections"]:
        require(type(row["bytes"]) is int and row["bytes"] > 0 and row["offset"] == offset, "signed section bounds")
        part = raw[12+size+offset:12+size+offset+row["bytes"]]
        require(len(part) == row["bytes"] and sha(part) == row["sha256"], "signed section integrity")
        if row["name"] == "domains":
            require(part[:8] == m["domains_format"].encode("ascii") + b"\0", "signed domain section format mismatch")
        offset += row["bytes"]
    require(12+size+offset == len(raw) and part[:10] == b"DNSFD2\0\0\x02\x01", "signed trailing bytes or DNSFD2 kind")
    return tag, files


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
            and existing.get("channel") == "candidate" and existing.get("compatibility") in (COMPAT, *SIGNED_COMPATS)
            and existing.get("artifact_type") == "unified_runtime_signatures", "foreign existing pointer")
    require(new.get("compatibility") in (COMPAT, *SIGNED_COMPATS), "foreign new pointer")
    require(existing.get("compatibility") not in SIGNED_COMPATS or (new.get("compatibility") in SIGNED_COMPATS and new.get("signed") is True), "refusing signed-to-legacy downgrade")
    old_v, new_v = version_tuple(existing["tag"]), version_tuple(new["tag"])
    require(old_v <= new_v, "refusing latest rollback")
    require(old_v != new_v or existing == new, "immutable pointer drift")


def production_descriptor(manifest):
    candidate = decode(manifest)
    require(candidate.get("signed") is True and candidate.get("channel") == "candidate"
            and candidate.get("production_importable") is False
            and candidate.get("compatibility") in SIGNED_COMPATS, "invalid production source manifest")
    return encode({**candidate, "channel": "production", "production_importable": True,
                   "candidate_manifest_sha256": sha(manifest)})


def validate_production_pointer(existing, new):
    require(existing.get("channel") == "production" and existing.get("signed") is True
            and existing.get("production_importable") is True
            and HEX.fullmatch(str(existing.get("candidate_manifest_sha256", "")))
            and existing.get("compatibility") in SIGNED_COMPATS, "foreign existing production pointer")
    old_v, new_v = version_tuple(existing["tag"]), version_tuple(new["tag"])
    require(old_v == new_v or (old_v[:-1] < new_v[:-1] and old_v[-1] < new_v[-1]),
            "refusing production rollback or nonmonotonic build")
    require(old_v != new_v or encode(existing) == encode(new), "immutable production pointer drift")
    candidate = dict(existing)
    candidate.pop("candidate_manifest_sha256")
    candidate.update(channel="candidate", production_importable=False)
    current = dict(new)
    current.pop("candidate_manifest_sha256")
    current.update(channel="candidate", production_importable=False)
    validate_pointer(candidate, current)


def discovery_files(manifest, request_raw):
    # Only the existing immutable signed-v2 request route is production-eligible.
    # Its prepare_signed verification and public asset readback precede writes.
    m = decode(manifest)
    request = decode(request_raw)
    result = {NS / "latest.json": manifest}
    if request.get("schema") == SIGNED_REQUEST:
        require(request.get("manifest_sha256") == sha(manifest), "production request manifest mismatch")
        result[NS / "production-latest.json"] = production_descriptor(manifest)
    else:
        require(m.get("signed") is False, "signed publication requires v2 request")
    return result


def validate_discovery_files(files):
    for path, raw in files.items():
        if path.exists():
            existing = decode(path.read_bytes())
            new = decode(raw)
            if path.name == "production-latest.json":
                validate_production_pointer(existing, new)
            else:
                validate_pointer(existing, new)
            if version_tuple(existing["tag"]) == version_tuple(new["tag"]):
                require(path.read_bytes() == raw, "immutable pointer bytes drift")


def git(*args):
    subprocess.run(["git", *args], check=True)


def publish(version, request_raw, tag, assets):
    require(os.environ.get("GITHUB_REPOSITORY") == REPO and os.environ.get("GITHUB_REF") == "refs/heads/main"
            and os.environ.get("GITHUB_ACTIONS") == "true" and bool(os.environ.get("GH_TOKEN")), "not authorized GitHub Actions main execution")
    pointers = discovery_files(assets[MANIFEST], request_raw)
    validate_discovery_files(pointers)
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
        require(download(tag, name, MAX if name in {n for _, n in SIGNED_FORMATS.values()} else 65536) == raw, "public asset mismatch: " + name)
        print("PUBLIC_DOWNLOAD_PASS", name, len(raw), sha(raw), flush=True)
    # Stage both pointers in one ordinary fast-forward commit. Preserve the
    # candidate manifest byte-for-byte for already-installed r238 consumers.
    git("fetch", "origin", "main")
    git("checkout", "-B", "pankratis-latest-pointer", "origin/main")
    require((NS / "publish-requests" / (version + ".json")).read_bytes() == request_raw, "request changed during publication")
    validate_discovery_files(pointers)
    for path, raw in pointers.items():
        path.write_bytes(raw)
    git("config", "user.name", "github-actions[bot]")
    git("config", "user.email", "41898282+github-actions[bot]@users.noreply.github.com")
    git("add", *(str(path) for path in pointers))
    changed = subprocess.check_output(["git", "diff", "--cached", "--name-only"], text=True).splitlines()
    require(set(changed) <= {str(path) for path in pointers}, "unexpected staged paths")
    if changed:
        git("commit", "-m", "pankratis: advance signature discovery to " + version)
        git("push", "origin", "HEAD:main")
    for attempt in range(10):
        try:
            for path, raw in pointers.items():
                url = f"https://raw.githubusercontent.com/{REPO}/main/{path}"
                with urllib.request.urlopen(urllib.request.Request(url, headers={"Cache-Control": "no-cache", "User-Agent": "pankratis-distribution-audit"}), timeout=30) as f:
                    if f.read(65537) != raw:
                        break
            else:
                print("PANKRATIS_PUBLIC_LATEST_PASS", version, sha(assets[MANIFEST]), flush=True)
                if NS / "production-latest.json" in pointers:
                    print("PANKRATIS_PRODUCTION_DISCOVERY_PASS", version, sha(pointers[NS / "production-latest.json"]), flush=True)
                return
        except urllib.error.URLError:
            pass
        time.sleep(attempt + 1)
    raise ValueError("public discovery verification failed")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--request-version", required=True)
    p.add_argument("--publish", action="store_true")
    a = p.parse_args()
    require(VERSION.fullmatch(a.request_version), "invalid version-build")
    raw = (NS / "publish-requests" / (a.request_version + ".json")).read_bytes()
    request = decode(raw)
    tag, assets = (prepare_signed(a.request_version, request) if request.get("schema") == SIGNED_REQUEST
                   else prepare(a.request_version, request))
    manifest = decode(assets[MANIFEST])
    name = SIGNED_FORMATS[manifest["domains_format"]][1] if manifest["signed"] else NAME
    print("PANKRATIS_CANDIDATE_PREPARE_PASS", tag, sha(assets[name]), sha(assets[MANIFEST]), flush=True)
    if a.publish:
        publish(a.request_version, raw, tag, assets)


if __name__ == "__main__":
    main()
