#!/usr/bin/env python3
"""Offline negative handoff controls using exact original candidate ZIPs."""
import argparse
from pathlib import Path
import runpy
import tempfile
import zipfile

module = runpy.run_path(str(Path(__file__).with_name("ci-acceptance-candidate.py")))
handoff, sha = module["handoff"], module["sha"]


def main():
    p=argparse.ArgumentParser()
    for name in ("full-zip","runtime-zip"):p.add_argument("--"+name,type=Path,required=True)
    for name in ("source-sha","run-id","full-id","runtime-id","full-digest","runtime-digest"):p.add_argument("--"+name,required=True)
    a=p.parse_args()
    input_pins=[a.source_sha,a.run_id,a.full_id,a.runtime_id,a.full_digest,a.runtime_digest]
    count=0
    with tempfile.TemporaryDirectory(prefix="ci-handoff-controls-") as temp:
        root=Path(temp)
        def no(label, change=None, full=None, runtime=None):
            nonlocal count
            pins=input_pins[:]
            if change:
                for index,value in change.items():pins[index]=value
            out=root/("out-"+str(count))
            try:
                handoff(a.full_zip if full is None else full,a.runtime_zip if runtime is None else runtime,out,*pins)
            except (ValueError, OSError, zipfile.BadZipFile):
                assert not out.exists(), "rejected handoff left a prepared candidate"
                count+=1
                print("PASS rejected "+label)
            else:
                raise AssertionError("accepted "+label)
        no("wrong original source",{0:"0"*40})
        no("wrong original run",{1:"9999999"})
        no("duplicate original artifact IDs",{3:a.full_id})
        no("wrong full ZIP digest",{4:"0"*64})
        no("wrong runtime ZIP digest",{5:"0"*64})
        no("swapped full/runtime outer artifacts",{4:a.runtime_digest,5:a.full_digest},
           full=a.runtime_zip,runtime=a.full_zip)
        # Even with a freshly recalculated ZIP hash, reject extra data and
        # duplicate original members, before extracting any arbitrary path.
        extra=root/"runtime-extra.zip"
        with zipfile.ZipFile(a.runtime_zip) as src,zipfile.ZipFile(extra,"w") as dest:
            for info in src.infolist():dest.writestr(info,src.read(info))
            dest.writestr("../escape","not allowed")
        no("unsafe extra runtime member",{5:sha(extra)},runtime=extra)
        duplicate=root/"duplicate-manifest.zip"
        with zipfile.ZipFile(a.full_zip) as src,zipfile.ZipFile(duplicate,"w") as dest:
            for info in src.infolist():
                data=src.read(info)
                if info.filename=="release-candidate.json":
                    data=data.rstrip()[:-1]+b', "source_sha": "'+a.source_sha.encode()+b'"}'
                dest.writestr(info,data)
        no("duplicate manifest field",{4:sha(duplicate)},full=duplicate)
        out=root/"existing";out.mkdir();sentinel=out/"keep";sentinel.write_text("untouched")
        try:handoff(a.full_zip,a.runtime_zip,out,*input_pins)
        except ValueError:assert sentinel.read_text()=="untouched";count+=1;print("PASS existing output preserved")
        else:raise AssertionError("overwrote existing output")
        print(f"{count} exact-handoff negative controls passed (no native execution)")
if __name__=="__main__":main()
