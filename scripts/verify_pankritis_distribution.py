#!/usr/bin/env python3
"""Shared product-specific signed transport verifier (no private keys or writes)."""
import argparse,base64,hashlib,json,re,subprocess,tempfile
from pathlib import Path
PRODUCT="argos-pankritis"
REPO="ant0nX/argos-distribution"
NS="pankritis/signatures"
VERSION=re.compile(r"[0-9]{4}\.[0-9]{2}\.[0-9]{2}\.[1-9][0-9]{0,5}\Z")
HEX=re.compile(r"[0-9a-f]{64}\Z")
FILES=("argos-signatures-primary.argosig2","argos-application-dns.argosig2","argos-ja4-context.argosig2","argos-domain-categories.bin","application-identity-map.json")
SCHEMAS=dict(zip(FILES,("ARGOSIG2/v4","ARGOSIG2/v4","ARGOSIG2/v4","ARGDOM3/v3","argos-application-identity-map-v1")))
COMPAT={"consumer":PRODUCT,"runtime_contract":1,"sniffer_evidence_schema":6}
SIGNED=("MANIFEST.json",*FILES[:3],"latest.json")
LAB_ASSETS=set(FILES)|{"MANIFEST.json","SHA256SUMS","latest.json"}
ASSETS=LAB_ASSETS|{n+".minisig" for n in SIGNED}
def sha(b):return hashlib.sha256(b).hexdigest()
def json_load(b):
 def unique(pairs):
  d={}
  for k,v in pairs:
   if k in d:raise ValueError("duplicate JSON field")
   d[k]=v
  return d
 return json.loads(b,object_pairs_hook=unique)
def encode(o):return (json.dumps(o,sort_keys=True,indent=2)+"\n").encode()
def require(ok,msg):
 if not ok:raise ValueError(msg)
def verify_signature(data,signature,key,pin):
 require(HEX.fullmatch(pin or "") and sha(key)==pin,"unprovisioned or wrong pinned public key")
 lines=key.splitlines()
 require(len(lines)==2 and lines[0].startswith(b"untrusted comment:"),"invalid public key")
 pk=base64.b64decode(lines[1],validate=True)
 sl=signature.splitlines()
 require(len(pk)==42 and pk[:2]==b"Ed" and len(sl)==4 and sl[0].startswith(b"untrusted comment: ") and sl[2].startswith(b"trusted comment: "),"invalid minisign envelope")
 sig=base64.b64decode(sl[1],validate=True);glob=base64.b64decode(sl[3],validate=True)
 require(len(sig)==74 and sig[:2]==b"ED" and sig[2:10]==pk[2:10] and len(glob)==64,"wrong key ID or unsupported legacy signature")
 with tempfile.TemporaryDirectory(prefix="argos-verify-") as tmp:
  p=Path(tmp);(p/"key.der").write_bytes(bytes.fromhex("302a300506032b6570032100")+pk[10:])
  for msg,raw in ((hashlib.blake2b(data).digest(),sig[10:]),(sig[10:]+sl[2][17:],glob)):
   (p/"message").write_bytes(msg);(p/"signature").write_bytes(raw)
   result=subprocess.run(["openssl","pkeyutl","-verify","-pubin","-keyform","DER","-inkey",str(p/"key.der"),"-rawin","-in",str(p/"message"),"-sigfile",str(p/"signature")],capture_output=True,timeout=10)
   require(result.returncode==0,"invalid detached signature")
 return pk[2:10][::-1].hex().upper()
def verify(root,key,pin,version):
 require(VERSION.fullmatch(version),"invalid version")
 require({p.name for p in root.iterdir()}==ASSETS and all(p.is_file() and not p.is_symlink() for p in root.iterdir()),"unexpected asset set")
 data={n:(root/n).read_bytes() for n in ASSETS}
 limits=dict(zip(FILES,(16*1024*1024,8*1024*1024,2*1024*1024,16*1024*1024,65536)))
 limits.update({"MANIFEST.json":65536,"SHA256SUMS":8192,"latest.json":8192})
 limits.update({n+".minisig":4096 for n in SIGNED})
 require(all(0<len(b)<=limits[n] for n,b in data.items()),"asset size limit")
 ids={verify_signature(data[n],data[n+".minisig"],key,pin) for n in SIGNED}
 require(len(ids)==1,"mixed signer")
 m=json_load(data["MANIFEST.json"]);latest=json_load(data["latest.json"])
 require(latest=={"product":PRODUCT,"channel":"stable","version":version,"manifest_sha256":sha(data["MANIFEST.json"])},"wrong discovery product, version or hash")
 require(m.get("product")==PRODUCT and m.get("version")==version and m.get("schema_version")==2 and type(m["schema_version"]) is int and m.get("channel")==m.get("signature_channel")=="stable" and m.get("authority")=="argos-official","wrong manifest product/channel/schema")
 require(m.get("consumer_compatibility")==COMPAT and all(type(m["consumer_compatibility"][k]) is type(v) for k,v in COMPAT.items()),"unsupported consumer compatibility")
 require(m.get("deployment_authorized") is True and isinstance(m.get("activation"),str) and m["activation"] not in ("","none") and "test" not in m["activation"].lower(),"official authorization missing")
 require(m.get("no_staging_source") is True and m.get("no_testing_source") is True and m.get("source_database")==f"stable/catalogs/{version}/stable-source.sqlite3" and HEX.fullmatch(m.get("stable_source_sha256","")) and HEX.fullmatch(m.get("source_manifest_sha256","")) and HEX.fullmatch(m.get("qualification_sha256","")),"invalid stable lineage")
 require(m.get("semantic_contract",{}).get("dns_application")=="context_only_no_os_vote" and m["semantic_contract"].get("ja4_client")=="evaluation_only_no_os_vote" and m["semantic_contract"].get("app_identity_map")=="exact_stable_dns_catalog_sha256","invalid semantics")
 require(set(m["files"])==set(FILES),"unexpected manifest files")
 for n in FILES:
  f=m["files"][n]
  require(f.get("product")==PRODUCT and f.get("artifact_schema")==SCHEMAS[n] and type(f.get("size")) is int and f["size"]==len(data[n]) and f.get("sha256")==sha(data[n]),"foreign or damaged artifact: "+n)
 sums=data["SHA256SUMS"].decode("ascii").splitlines()
 require(len(sums)==len(FILES) and set(sums)=={sha(data[n])+"  "+n for n in FILES},"checksum mismatch")
 mp=json_load(data[FILES[4]])
 require(mp.get("version")==version and mp.get("channel")=="stable" and mp.get("catalog_sha256")==sha(data[FILES[1]]) and mp.get("identity_vote") is False,"map binding mismatch")
 require(data[FILES[3]][:8]==b"ARGDOM3\0","domain format")
 return m,data
def verify_lab(root,version):
 require(VERSION.fullmatch(version),"invalid version")
 require({p.name for p in root.iterdir()}==LAB_ASSETS and all(p.is_file() and not p.is_symlink() for p in root.iterdir()),"unexpected LAB asset set")
 data={n:(root/n).read_bytes() for n in LAB_ASSETS}
 m=json_load(data["MANIFEST.json"]);latest=json_load(data["latest.json"])
 require(latest=={"product":PRODUCT,"channel":"stable","version":version,"manifest_sha256":sha(data["MANIFEST.json"])},"wrong discovery product, version or hash")
 require(m.get("product")==PRODUCT and m.get("version")==version and m.get("schema_version")==2 and type(m["schema_version"]) is int and m.get("channel")==m.get("signature_channel")=="stable" and m.get("authority")=="argos-official","wrong manifest product/channel/schema")
 require(m.get("consumer_compatibility")==COMPAT and all(type(m["consumer_compatibility"][k]) is type(v) for k,v in COMPAT.items()),"unsupported consumer compatibility")
 require(type(m.get("deployment_authorized")) is bool and isinstance(m.get("activation"),str),"invalid LAB activation metadata")
 require(m.get("no_staging_source") is True and m.get("no_testing_source") is True and m.get("source_database")==f"stable/catalogs/{version}/stable-source.sqlite3" and HEX.fullmatch(m.get("stable_source_sha256","")) and HEX.fullmatch(m.get("source_manifest_sha256","")) and HEX.fullmatch(m.get("qualification_sha256","")),"invalid stable lineage")
 require(m.get("semantic_contract",{}).get("dns_application")=="context_only_no_os_vote" and m["semantic_contract"].get("ja4_client")=="evaluation_only_no_os_vote" and m["semantic_contract"].get("app_identity_map")=="exact_stable_dns_catalog_sha256","invalid semantics")
 require(set(m["files"])==set(FILES),"unexpected manifest files")
 for n in FILES:
  f=m["files"][n]
  require(f.get("product")==PRODUCT and f.get("artifact_schema")==SCHEMAS[n] and type(f.get("size")) is int and f["size"]==len(data[n]) and f.get("sha256")==sha(data[n]),"foreign or damaged artifact: "+n)
 rows=data["SHA256SUMS"].decode("ascii").splitlines()
 require(len(rows)==len(FILES) and set(rows)=={sha(data[n])+"  "+n for n in FILES},"checksum mismatch")
 mp=json_load(data[FILES[4]])
 require(mp.get("version")==version and mp.get("channel")=="stable" and mp.get("catalog_sha256")==sha(data[FILES[1]]) and mp.get("identity_vote") is False,"map binding mismatch")
 require(data[FILES[3]][:8]==b"ARGDOM3\0","domain format")
 return m,data

def request_lab(version,m,data):
 return {"schema":"argos-pankritis-lab-stable-publish-request-v1","profile":"lab","product":PRODUCT,"channel":"stable","version":version,"tag":"pankritis-signatures-v"+version,"manifest_sha256":sha(data["MANIFEST.json"]),"stable_source_sha256":m["stable_source_sha256"],"assets":{n:sha(b) for n,b in sorted(data.items())},"no_staging":True,"no_testing":True,"deployment":False}

def request(version,m,data):
 return {"schema":"argos-pankritis-stable-publish-request-v2","product":PRODUCT,"channel":"stable","version":version,"tag":"pankritis-signatures-v"+version,"stable_source_sha256":m["stable_source_sha256"],"assets":{n:sha(b) for n,b in sorted(data.items())},"no_staging":True,"no_testing":True,"deployment":False}
def main():
 p=argparse.ArgumentParser();p.add_argument("--release-dir",type=Path,required=True);p.add_argument("--version",required=True);p.add_argument("--profile",choices=("lab","production"),default="production");p.add_argument("--key",type=Path);p.add_argument("--key-sha256");p.add_argument("--request",type=Path,required=True)
 a=p.parse_args()
 if a.profile=="lab":
  m,data=verify_lab(a.release_dir,a.version);expected=request_lab(a.version,m,data)
 else:
  require(a.key is not None and a.key_sha256,"production key pin required");m,data=verify(a.release_dir,a.key.read_bytes(),a.key_sha256,a.version);expected=request(a.version,m,data)
 require(json_load(a.request.read_bytes())==expected,"publish request mismatch")
 print("PANKRITIS_DISTRIBUTION_VERIFY_PASS",a.profile,a.version,len(data))
if __name__=="__main__":main()

[executed on device: argos-remote (44913c0e-f900-4710-8530-4a63cc18c897)]