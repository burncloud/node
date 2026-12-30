#!/usr/bin/env python3
"""Exact Windows receive-only EXE synthetic combined CMS -> parser and local dial proof."""
import argparse, base64, json, os, runpy, subprocess, tempfile
from pathlib import Path

M=runpy.run_path(str(Path(__file__).with_name("test-native-ticket-cms-e2e.py")))
Node,need,sha=M["Node"],M["need"],M["sha"]
PIN="701c0ac2da8c8e0e54511932ee315ec59cca1447a92d31147b8cc6768e2eab3a"
KEYS=("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
      "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
def opaque(path,idx,digest="1",table="2"):
    # Inert all-zero caps, RFC test public keys, explicit local ports only.
    v={"addr":{"id":KEYS[idx],"addrs":[{"Ip":f"127.0.0.1:{1+idx}"}]},
       "cap":"0"*64,"content":{"digest":"sha256:"+digest*64,"size":24,"index":"sha256:"+table*64}}
    path.write_bytes(b"burncloud1_"+base64.urlsafe_b64encode(json.dumps(v,separators=(",",":")).encode("ascii")).rstrip(b"=")+b"\n")
def run(binary,ps,report):
    need(os.name=="nt" and sha(binary)==PIN,"exact Windows candidate required")
    rx=None
    with tempfile.TemporaryDirectory(prefix="bc-native-combined-exact-") as tmp:
        root=Path(tmp)
        try:
            rx=Node(root/"receiver",binary,"receive-direct")
            helper=Path(__file__).with_suffix(".ps1").resolve()
            first=root/"first.inert";opaque(first,0)
            outcomes={}
            for case in ("wrong-pin","wrong-table","same-pin"):
                second=root/(case+".inert")
                opaque(second,1,digest="3" if case=="wrong-pin" else "1",table="4" if case=="wrong-table" else "2")
                child=subprocess.run([str(ps),"-NoProfile","-NonInteractive","-File",str(helper),"-Binary",str(binary),
                    "-FirstOpaque",str(first),"-SecondOpaque",str(second),"-Case",case],env=rx.env,cwd=root,
                    stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=100,text=True)
                if child.returncode or f"SYNTHETIC_COMBINED_EXACT_PASS {case}" not in child.stdout:
                    raise ValueError("exact combined fixture failed at "+case)
                state=rx.api("/api/p2p")
                need(state.get("receive_only") is True and state.get("relay") is False
                     and not state.get("source_file") and not state.get("shares") and not state.get("peers")
                     and state.get("downloaded")==state.get("uploaded")==0 and not state.get("active"),"receiver policy or unexpected data")
                last=state.get("last")
                if case!="same-pin":
                    need(last is None and not state.get("node_id"),"wrong pin/table started a peer network")
                    outcomes[case]={"rejected_before_network":True}
                else:
                    need(last and last.get("status")=="interrupted" and last.get("peer_bytes")==last.get("origin_bytes")==0,"inert local outcome")
                    phase=last.get("phases",{})
                    dial=phase.get("transport_observation",{})
                    need(dial.get("dial_attempts")==2 and phase.get("verified_table_sources")==0,"both valid inert sources did not reach dial stage")
                    outcomes[case]={"accepted_exact_two_source_framing":True,"loopback_dial_attempts":2,
                                    "verified_table_sources":0,"verified_peer_bytes":0,"origin_bytes":0,"no_model_acquired":True}
                need(not (rx.root/"models"/"blobs"/("sha256-"+"1"*64)).exists(),"unexpected model blob")
            report.write_text(json.dumps({"result":"pass","scope":"native exact Windows EXE; actual synthetic combined CMS, no real grant or WAN, only inert loopback dials",
                 "binary_sha256":PIN,"cases":outcomes},indent=2))
            print("Actual native combined CMS reached both local inert sources; wrong independent pin/table blocked before networking: PASS")
        finally:
            if rx:rx.stop()
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("binary","powershell","report"):p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args()
    try:run(a.binary.resolve(strict=True),a.powershell.resolve(strict=True),a.report)
    except Exception as e:raise SystemExit("Native exact combined fixture stopped: "+type(e).__name__) from None
