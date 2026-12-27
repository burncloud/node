"""CI-only cache provenance and publication helper; never part of the runtime.

Only a successful same-repository default-main Rust push can publish a receipt.
Do not trust a cache merely because its key matched. Verify the original
successful producer, ancestry, dependency/toolchain identity and archive SHA.
"""
import argparse
import hashlib
import io
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.request
import tomllib
import zipfile
from pathlib import Path

MAX_BYTES = 512 * 1024**2
REPO_LIMIT_GUARD = 9_000_000_000
SCHEMA = "burncloud-linux-dependency-cache-v1"
ARTIFACT_PREFIX = "burncloud-node-linux-deps-v1-"
KEY_PREFIX = "burncloud-node-linux-deps-v1-"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def file_digest(path):
    with Path(path).open("rb") as f:
        return hashlib.file_digest(f,"sha256").hexdigest()


def exact_hex(value, size):
    return isinstance(value,str) and re.fullmatch(f"[a-f0-9]{{{size}}}",value) is not None


def integer(value):
    return type(value) is int and value >= 0


def check(condition, why):
    if not condition:
        raise ValueError(why)


def checked_json_bytes(raw):
    def unique(items):
        d={}
        for k,v in items:
            check(k not in d,"duplicate JSON key")
            d[k]=v
        return d
    check(len(raw)<=64*1024,"oversize receipt")
    return json.loads(raw,object_pairs_hook=unique)


def git(*args):
    return subprocess.check_output(["git",*args],text=True).strip()


def inputs(toolchain):
    check(exact_hex(toolchain,64),"invalid toolchain fingerprint")
    lock=tomllib.loads(Path("Cargo.lock").read_text())
    roots=[p for p in lock["package"] if "source" not in p]
    check(len(roots)==1 and roots[0]["name"]=="burncloud-node","changed local dependency graph; cold build")
    check(all(p["source"].startswith("registry+") and exact_hex(p.get("checksum"),64)
              for p in lock["package"] if "source" in p),"non-registry dependency; cold build")
    expected_tests={"deploy","peer_transfer","service","standalone"}
    check({p.stem for p in Path("tests").glob("*.rs")}==expected_tests and
          not any(p.is_dir() for p in Path("tests").iterdir()),"changed integration target set; cold build")
    cfg=tomllib.loads(Path("Cargo.toml").read_text())
    bins=cfg.get("bin",[])
    check(len(bins)==1 and bins[0].get("name")=="burncloud" and bins[0].get("path")=="src/main.rs" and
          not any(k in cfg for k in ("lib","test","example","bench","workspace")) and
          not Path("build.rs").exists() and not Path("src/lib.rs").exists() and
          not Path("src/bin").exists(),"changed product target set; cold build")
    paths=["Cargo.toml","Cargo.lock","scripts/run-portable-build.sh",
           "scripts/ci-linux-dependency-cache.py","scripts/ci-linux-dependency-cache.sh",
           "scripts/verify-ci-dependency-cache-archive.py","scripts/verify-uploaded-candidate.py"]
    paths+=git("ls-files","deploy/portable-build",".cargo","rust-toolchain","rust-toolchain.toml").splitlines()
    hashes={p:file_digest(p) for p in sorted(set(paths))}
    data={"schema":SCHEMA,"toolchain_fingerprint":toolchain,"inputs":hashes}
    data["fingerprint"]=digest(json.dumps(data,sort_keys=True,separators=(",",":")).encode())
    return data


def gh(path):
    return json.loads(subprocess.check_output(["gh","api",path],timeout=20))


def load_readback():
    # Importing the existing bounded downloader must not dirty the exact
    # packaging checkout with an untracked bytecode file.
    sys.dont_write_bytecode=True
    spec=importlib.util.spec_from_file_location("artifact_readback",Path(__file__).with_name("verify-uploaded-candidate.py"))
    mod=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def artifact_zip(repo, artifact, artifact_name, run_id):
    # Reuse project's proven bounded exact-ID downloader. No authorization is
    # forwarded across the GitHub API's signed blob-store redirect.
    mod=load_readback()
    size=artifact.get("size_in_bytes")
    zip_digest=artifact.get("digest","")
    check(integer(size) and 0<size<=64*1024 and zip_digest.startswith("sha256:") and
          exact_hex(zip_digest[7:],64),"invalid bounded artifact metadata")
    headers=mod.api_headers(os.environ["GH_TOKEN"])
    endpoint=f"https://api.github.com/repos/{repo}/actions/artifacts/{artifact['id']}"
    opener=urllib.request.build_opener(mod.NoRedirect())
    observed=mod.metadata(opener,endpoint,headers,artifact["id"],run_id,zip_digest[7:],artifact_name)
    check(observed==size,"artifact metadata changed")
    with tempfile.TemporaryDirectory() as d:
        target=Path(d)/"receipt.zip"
        mod.stream_zip(opener,endpoint,headers,target,size)
        raw=target.read_bytes()
    check(len(raw)==size and digest(raw)==zip_digest[7:],"artifact readback mismatch")
    return raw


def manifest_from_zip(raw, artifact, name):
    check(artifact.get("name")==name and not artifact.get("expired"),"wrong/expired artifact")
    check(integer(artifact.get("size_in_bytes")) and artifact["size_in_bytes"]==len(raw),"artifact size mismatch")
    check(artifact.get("digest")=="sha256:"+digest(raw),"artifact SHA mismatch")
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        check(z.namelist()==["cache-receipt.json"] and z.testzip() is None,"wrong receipt layout")
        check(z.getinfo("cache-receipt.json").file_size<=64*1024,"oversize receipt")
        return checked_json_bytes(z.read("cache-receipt.json"))


def validate_provenance(m,a,run,compare,repo_id,base,input_data):
    fp=input_data["fingerprint"]
    workflow=a.get("workflow_run",{})
    check(a.get("name")==ARTIFACT_PREFIX+fp and a.get("expired") is False,"artifact name or expiry")
    check(m.get("schema")==SCHEMA and m.get("input")==input_data,"input fingerprint mismatch")
    check(m.get("repo_id")==repo_id and workflow.get("repository_id")==repo_id and
          workflow.get("head_repository_id")==repo_id,"wrong repository")
    check(run.get("repository",{}).get("id")==repo_id and run.get("head_repository",{}).get("id")==repo_id,
          "wrong producer repository")
    source=m.get("source_sha")
    check(exact_hex(source,40) and exact_hex(m.get("source_tree"),40) and exact_hex(base,40),"invalid source")
    check(run.get("head_sha")==source and workflow.get("head_sha")==source and
          run.get("head_branch")=="main" and workflow.get("head_branch")=="main","wrong producer head")
    check(run.get("path")==".github/workflows/check.yml" and run.get("event")=="push" and
          run.get("conclusion")=="success","producer not successful trusted main push")
    check(integer(run.get("id")) and run["id"]==workflow.get("id")==m.get("run_id") and
          integer(run.get("run_attempt")) and run["run_attempt"]==m.get("run_attempt"),"wrong run/attempt")
    check(compare.get("status") in ("ahead","identical") and
          compare.get("base_commit",{}).get("sha")==source and
          compare.get("merge_base_commit",{}).get("sha")==source,"producer not ancestor of exact PR base")
    expected=f"{KEY_PREFIX}{fp}-{source}-{m['run_id']}-{m['run_attempt']}"
    check(m.get("cache_key")==expected and exact_hex(m.get("archive_sha256"),64),"cache key/hash")
    check(integer(m.get("archive_bytes")) and 0<m["archive_bytes"]<=MAX_BYTES,"archive size")
    return expected


def exact_main_cache(repo,key):
    # Inspect every repository ref, not merely main. A known same-key PR
    # shadow may be preferred by the cache service: refuse it entirely.
    data=gh(f"repos/{repo}/actions/caches?key={key}&per_page=100")
    caches=data.get("actions_caches",[])
    check(integer(data.get("total_count")) and data["total_count"]<=len(caches),"cache listing incomplete")
    exact=[c for c in caches if c.get("key")==key]
    return len(exact)==1 and exact[0].get("ref")=="refs/heads/main"


def discover(input_data,base,repo,repo_id):
    check(exact_hex(base,40) and integer(repo_id),"invalid base")
    name=ARTIFACT_PREFIX+input_data["fingerprint"]
    listing=gh(f"repos/{repo}/actions/artifacts?name={name}&per_page=20")
    for a in listing.get("artifacts",[])[:8]:
        try:
            wr=a["workflow_run"]; src=wr["head_sha"]; rid=wr["id"]
            check(exact_hex(src,40) and integer(rid) and integer(a["id"]),"invalid metadata")
            run=gh(f"repos/{repo}/actions/runs/{rid}")
            check(run.get("event")=="push" and run.get("head_branch")=="main" and run.get("conclusion")=="success","not trusted")
            compare=({"status":"identical","base_commit":{"sha":src},"merge_base_commit":{"sha":src}}
                     if src==base else gh(f"repos/{repo}/compare/{src}...{base}?per_page=1"))
            m=manifest_from_zip(artifact_zip(repo,a,name,rid),a,name)
            key=validate_provenance(m,a,run,compare,repo_id,base,input_data)
            commit=gh(f"repos/{repo}/git/commits/{src}")
            check(commit.get("sha")==src and commit.get("tree",{}).get("sha")==m["source_tree"],"producer tree mismatch")
            check(exact_main_cache(repo,key),"no exact main cache")
            return m
        except (KeyError,TypeError,ValueError,RuntimeError,subprocess.SubprocessError,zipfile.BadZipFile) as e:
            print("CI dependency cache candidate not eligible:",type(e).__name__)
    return None


def write_json(path,data):
    Path(path).write_text(json.dumps(data,sort_keys=True,indent=2)+"\n")


def prepare(args):
    root=Path(args.root)
    check(root.is_dir() and not root.is_symlink(),"invalid cache root")
    d=inputs(args.toolchain)
    write_json(root/"input.json",d)
    repo=os.environ["GITHUB_REPOSITORY"]
    repo_id=int(os.environ["GITHUB_REPOSITORY_ID"])
    check(re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+",repo) is not None,"invalid repository")
    m=discover(d,args.base,repo,repo_id)
    if m:
        write_json(root/"trusted-receipt.json",m)
        print("Existing trusted main dependency cache generation found")
        emit_outputs({
            "cache_key":m["cache_key"],
            "receipt_sha256":file_digest(root/"trusted-receipt.json"),
            "archive_sha256":m["archive_sha256"],
            "publish":"false",
            "restore":"true" if args.mode=="pr" else "false",
        })
    else:
        emit_outputs({"publish":"true" if args.mode=="main" else "false","restore":"false"})
        print("No eligible trusted dependency cache; cold build")


def emit_outputs(outputs):
    # Validate the entire record before a single append; restore/ready never
    # appears ahead of its required provenance outputs. The workflow also
    # gates every consumer on the producer step's actual successful outcome.
    keys=set(outputs)
    if keys=={"publish","restore"}:
        check(outputs["restore"]=="false","cache miss cannot request restore")
    elif keys=={"cache_key","receipt_sha256","archive_sha256","publish","restore"}:
        check(outputs["publish"]=="false","trusted receipt cannot republish")
    elif keys=={"key","artifact_name","ready"}:
        check(outputs["ready"]=="true","incomplete publication record")
    else:
        raise ValueError("incomplete workflow output record")
    for key,value in outputs.items():
        if key in {"restore","publish","ready"}:
            valid=value in {"true","false"} if isinstance(value,str) else False
        elif key in {"receipt_sha256","archive_sha256"}:
            valid=exact_hex(value,64)
        elif key in {"cache_key","key"}:
            valid=isinstance(value,str) and re.fullmatch(
                re.escape(KEY_PREFIX)+r"[a-f0-9]{64}-[a-f0-9]{40}-[1-9][0-9]*-[1-9][0-9]*",value) is not None
        elif key=="artifact_name":
            valid=isinstance(value,str) and re.fullmatch(re.escape(ARTIFACT_PREFIX)+r"[a-f0-9]{64}",value) is not None
        else:
            valid=False
        check(valid,"invalid workflow output")
    with open(os.environ["GITHUB_OUTPUT"],"a") as f:
        f.write("".join(f"{key}={value}\n" for key,value in outputs.items()))


def publish_receipt(args):
    r=Path(args.root); d=json.loads((r/"input.json").read_text())
    p=r/"dependency.tar.zst"
    check(p.is_file() and not p.is_symlink() and 0<p.stat().st_size<=MAX_BYTES,"snapshot size")
    check(os.environ.get("GITHUB_EVENT_NAME")=="push" and os.environ.get("GITHUB_REF")=="refs/heads/main","publish only main push")
    source=git("rev-parse","HEAD"); tree=git("rev-parse","HEAD^{tree}")
    check(source==os.environ["GITHUB_SHA"] and exact_hex(tree,40),"wrong publisher checkout")
    rid,attempt=int(os.environ["GITHUB_RUN_ID"]),int(os.environ["GITHUB_RUN_ATTEMPT"])
    key=f"{KEY_PREFIX}{d['fingerprint']}-{source}-{rid}-{attempt}"
    m={"schema":SCHEMA,"repo_id":int(os.environ["GITHUB_REPOSITORY_ID"]),"source_sha":source,
       "source_tree":tree,"run_id":rid,"run_attempt":attempt,"input":d,
       "cache_key":key,"archive_bytes":p.stat().st_size,"archive_sha256":file_digest(p)}
    write_json(r/"cache-receipt.json",m)
    emit_outputs({"key":key,"artifact_name":ARTIFACT_PREFIX+d["fingerprint"],"ready":"true"})


def verify_restore(args):
    r=Path(args.root); p=r/"dependency.tar.zst"; raw=(r/"trusted-receipt.json").read_bytes()
    # Captured workflow outputs were set BEFORE the cache action. Do not
    # trust local receipt files if an outer cache archive replaced them.
    check(exact_hex(os.environ.get("TRUSTED_RECEIPT_SHA256"),64) and
          digest(raw)==os.environ["TRUSTED_RECEIPT_SHA256"],"trusted receipt changed")
    m=checked_json_bytes(raw)
    check(m["archive_sha256"]==os.environ.get("TRUSTED_ARCHIVE_SHA256") and
          m["cache_key"]==os.environ.get("TRUSTED_CACHE_KEY"),"trusted workflow output mismatch")
    d=json.loads((r/"input.json").read_text())
    check(m["input"]==d,"local input changed")
    check(p.is_file() and not p.is_symlink() and p.stat().st_size==m["archive_bytes"]<=MAX_BYTES,"cache size mismatch")
    check(file_digest(p)==m["archive_sha256"],"untrusted cache archive")
    print("Exact trusted-main dependency archive SHA verified")


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    sub=parser.add_subparsers(dest="task",required=True)
    prep=sub.add_parser("prepare");prep.add_argument("--root",required=True);prep.add_argument("--toolchain",required=True)
    prep.add_argument("--base",required=True);prep.add_argument("--mode",choices=("pr","main"),required=True)
    for name in ("publish","verify"):
        c=sub.add_parser(name);c.add_argument("--root",required=True)
    args=parser.parse_args()
    if args.task=="prepare":prepare(args)
    elif args.task=="publish":publish_receipt(args)
    else:verify_restore(args)
