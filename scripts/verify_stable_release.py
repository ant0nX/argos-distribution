#!/usr/bin/env python3
"""Fail-closed verifier for Stable signature distribution inputs and latest pointer."""
from __future__ import annotations
import argparse,hashlib,json,re
from pathlib import Path
VERSION_RE=re.compile(r"^[0-9]{4}\.[0-9]{2}\.[0-9]{2}\.[0-9]+$")
ARTIFACTS=(
 "argos-signatures-primary.argosig2",
 "argos-application-dns.argosig2",
 "argos-ja4-context.argosig2",
 "argos-domain-categories.bin",
 "application-identity-map.json",
)
META=("authenticity.json","qualification.json","stable-release-manifest.json")
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def load(p):return json.loads(Path(p).read_text())
def verify(root:Path,repo:str):
 allowed=set(ARTIFACTS)|set(META)|{"SHA256SUMS.txt"}
 if {p.name for p in root.iterdir()}!=allowed or any(p.is_symlink() or not p.is_file() for p in root.iterdir()):
  raise ValueError("unexpected distribution files; exactly the approved asset set is required")
 if repo!="ant0nX/argos-distribution":raise ValueError("canonical repository required")
 m=load(root/"stable-release-manifest.json")
 if m.get("schema")!="argos-stable-distribution-v1":raise ValueError("manifest schema")
 if m.get("repository")!=repo or m.get("channel")!="stable":raise ValueError("repo/channel")
 v=m.get("version","")
 if not VERSION_RE.fullmatch(v) or m.get("tag")!=f"stable-v{v}":raise ValueError("version/tag")
 if not m.get("atomic_latest") or not m.get("no_staging_distribution") or not m.get("no_testing_distribution"):
  raise ValueError("Stable-only flags")
 if m.get("deployment") is not False:raise ValueError("distribution cannot deploy")
 if len(m.get("artifacts",{}))!=len(ARTIFACTS) or set(m.get("artifacts",{}))!=set(ARTIFACTS):raise ValueError("exact five Stable artifacts required")
 for name in ARTIFACTS:
  p=root/name; a=m["artifacts"][name]
  if not p.is_file() or p.stat().st_size!=a["bytes"] or sha(p)!=a["sha256"]:raise ValueError("artifact drift: "+name)
  if a.get("record_count",0)<=0:raise ValueError("missing record count: "+name)
  if a.get("url")!=f"https://github.com/{repo}/releases/download/{m['tag']}/{name}":raise ValueError("versioned URL drift: "+name)
 mapping=load(root/"application-identity-map.json")
 dns=m["artifacts"]["argos-application-dns.argosig2"]
 mp=m["artifacts"]["application-identity-map.json"]
 if mapping.get("catalog_sha256")!=dns["sha256"] or mp["compatibility"].get("catalog_sha256")!=dns["sha256"] or len(mapping.get("records",[]))!=mp["record_count"]:raise ValueError("application map binding/count")
 header=(root/"argos-domain-categories.bin").read_bytes()[:16]
 if header[:8]!=b"ARGDOM3\0" or int.from_bytes(header[8:10],"little")!=3 or int.from_bytes(header[12:16],"little")!=m["artifacts"]["argos-domain-categories.bin"]["record_count"]:raise ValueError("ARGDOM3 format/count")
 auth=load(root/"authenticity.json")
 if auth.get("policy_id")!="argos-artifact-authenticity-v1":raise ValueError("trust policy")
 if auth.get("algorithm")!="Ed25519" or auth.get("format")!="minisign-compatible" or auth.get("mode")!="detached":
  raise ValueError("signature contract")
 if auth.get("signature_required_for_runtime_activation") is not True:raise ValueError("auth boundary")
 if auth.get("private_key_in_repository_forbidden") is not True:raise ValueError("private key policy")
 if auth.get("signed") is False:
  if auth.get("activation_eligible") is not False:raise ValueError("unsigned activation")
  if auth.get("provisioning_status")!="PRODUCTION_KEY_NOT_YET_PROVISIONED":raise ValueError("key status")
  if any(auth.get("artifact_signatures",{}).get(n) is not None for n in ARTIFACTS):raise ValueError("false signature metadata")
 elif auth.get("signed") is True:
  raise ValueError("signed mode requires provisioned cryptographic verifier; refusing metadata-only trust")
 else:raise ValueError("signed flag")
 if auth.get("version")!=v or auth.get("channel")!="stable":raise ValueError("authenticity version/channel")
 if m.get("authenticity")!={"asset":"authenticity.json","policy_id":auth["policy_id"],"signed":auth["signed"],"activation_eligible":auth["activation_eligible"]}:raise ValueError("authenticity summary mismatch")
 if m.get("activation_eligible")!=auth.get("activation_eligible"):raise ValueError("activation metadata mismatch")
 q=load(root/"qualification.json")
 if m.get("qualification_sha256")!=sha(root/"qualification.json"):raise ValueError("qualification hash")
 if not q.get("complete_rebuild_byte_identical") or not q.get("source_only_stable"):raise ValueError("qualification")
 expected=[*ARTIFACTS,*META]
 rows=(root/"SHA256SUMS.txt").read_text().splitlines()
 if len(rows)!=len(expected):raise ValueError("checksum count")
 for row,name in zip(rows,expected):
  h,n=row.split("  ",1)
  if n!=name or h!=sha(root/name):raise ValueError("checksum: "+name)
 return m,auth,q
def latest(m,manifest_sha,checksums_sha):
 release_download=m["release_url"].replace("/releases/tag/","/releases/download/")
 return {
  "schema":"argos-stable-latest-v1","channel":"stable","version":m["version"],"tag":m["tag"],
  "release_url":m["release_url"],"manifest_url":release_download+"/stable-release-manifest.json",
  "manifest_sha256":manifest_sha,"checksums_url":release_download+"/SHA256SUMS.txt",
  "checksums_sha256":checksums_sha,"activation_eligible":m["activation_eligible"],
  "authenticity":m["authenticity"],"artifacts":m["artifacts"],"atomic":True,
 }
def main():
 p=argparse.ArgumentParser();p.add_argument("--release-dir",type=Path,required=True);p.add_argument("--repo",required=True)
 p.add_argument("--write-latest",type=Path)
 a=p.parse_args();m,_,_=verify(a.release_dir,a.repo)
 if a.write_latest:
  x=latest(m,sha(a.release_dir/"stable-release-manifest.json"),sha(a.release_dir/"SHA256SUMS.txt"))
  a.write_latest.parent.mkdir(parents=True,exist_ok=True)
  a.write_latest.write_text(json.dumps(x,indent=2,sort_keys=True)+"\n")
 print("STABLE_DISTRIBUTION_VERIFY_PASS",m["version"],len(m["artifacts"]),m["activation_eligible"])
if __name__=="__main__":main()

[executed on device: argos-remote (44913c0e-f900-4710-8530-4a63cc18c897)]