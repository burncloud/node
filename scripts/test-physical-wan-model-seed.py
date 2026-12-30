#!/usr/bin/env python3
"""Offline redaction and exact one-shot validation. No actual ticket or network."""
from pathlib import Path
from tempfile import TemporaryDirectory
import base64
import hashlib
import json
import os
import runpy
from unittest.mock import patch

m = runpy.run_path(str(Path(__file__).with_name("physical-wan-model-seed.py")))
passed = 0


def rejects(fn, *args):
    global passed
    try:
        fn(*args)
    except ValueError:
        passed += 1
        return
    raise AssertionError("unexpected acceptance")


net = {"report_status":"available","bound_ipv4":True,"bound_ipv6":True,
       "udp_ipv4_roundtrip":False,"udp_ipv6_roundtrip":True,"global_ipv4_observed":False,
       "global_ipv6_observed":True,"preferred_relay_observed":True,"mapping_varies_ipv4":None,
       "mapping_varies_ipv6":False,"https_relay_min_ms":180,"qad_ipv4_min_ms":None,"qad_ipv6_min_ms":200,
       "global_address":"private-example"}
path = {"kind":"relay","rtt_ms":200,"cwnd_bytes":4096,"mtu_bytes":1200,"congestion_events":5,
        "sent_packets":100,"lost_packets":10,"quic_rx_bytes":200,"quic_tx_bytes":10000,
        "bandwidth_estimate_bps":None,"remote_address":"private-example"}
transport={"direct_ipv4_paths":0,"direct_ipv6_paths":0,"relay_paths":1,"connection_quic_rx_bytes":200,
           "connection_quic_tx_bytes":10000,"connection_sent_packets":100,"connection_lost_packets":10,
           "selected":path}
sample={"attempt":0,"elapsed_ms":30000,"authorized_tables":1,"prepared_pieces":2,"prepared_bytes":8388608,
        "active_pieces":1,"peak_active_pieces":1,"quic_submitted_body_bytes":4194304,
        "transport_acked_body_bytes":0,"transport_acked_pieces":0,"interrupted_pieces":1,
        "state":"active","transport":transport,"node_id":"private-synthetic"}
state={"enabled":True,"relay_policy":"public","receive_only":False,"source_file":False,
       "upload_limit_bps":8388608,"uploaded":8388608,"network_observation":net,
       "upload_observation":{"active":[sample],"recent_closed":[]},"node_id":"private-synthetic"}
row=m["observation"](state)
assert row["prepared_total_bytes"]==8388608 and row["transport_acked_observed_bytes"]==0
assert "private" not in json.dumps(row)
passed += 1
assert "relay_endpoint_slot" not in m["transport"](transport)["selected"]
passed += 1
path["relay_endpoint_slot"]=3
assert m["transport"](transport)["selected"]["relay_endpoint_slot"]==3
assert "private" not in json.dumps(m["transport"](transport))
passed+=1
path["relay_endpoint_slot"]=64
rejects(m["transport"],transport)
path["relay_endpoint_slot"]="private-example"
rejects(m["transport"],transport)
path["relay_endpoint_slot"]=3
path["kind"]="direct_ipv4"
rejects(m["transport"],transport)
path["kind"]="relay"
path["relay_endpoint_slot"]=None
assert "relay_endpoint_slot" not in m["transport"](transport)["selected"]
passed+=1
del path["relay_endpoint_slot"]
sample["transport_acked_body_bytes"]=4194305
rejects(m["observation"],state)
sample["transport_acked_body_bytes"]=4194304
assert m["observation"](state)["transport_acked_observed_bytes"]==4194304
passed+=1
path["kind"]="private-example"
rejects(m["observation"],state)
path["kind"]="relay"
state["relay_policy"]="custom"
rejects(m["observation"],state)
assert m["observation"](state,"custom")["prepared_total_bytes"]==8388608
passed+=1
state["relay_policy"]="public"
rejects(m["observation"],state,"custom")
state["upload_observation"]["active"]=[sample,sample]
rejects(m["observation"],state)
state["upload_observation"]["active"]=[sample]
net["udp_ipv4_roundtrip"]=1
rejects(m["observation"],state)
net["udp_ipv4_roundtrip"]=False
req={"WAN_REQUEST_ID":"wan-3060-20261230-010000","WAN_RUN_ID":"1","WAN_ARTIFACT_ID":"2",
     "WAN_ZIP_SHA":"a"*64,"WAN_SOURCE_SHA":"b"*40,"WAN_ARCHIVE_SHA":"c"*64,
     "WAN_BINARY_SHA":"d"*64,"WAN_CERTIFICATE_SHA":"e"*64}
with patch.dict(os.environ,req,clear=True):
    assert m["request"]()["run_id"]=="1"
    passed+=1
with patch.dict(os.environ,{**req,"WAN_REQUEST_ID":"arbitrary"},clear=True):
    rejects(m["request"])
with patch.dict(os.environ,{**req,"WAN_OWNED_RELAY_CONFIG_FILE":"/synthetic"},clear=True):
    rejects(m["request"])
with patch.dict(os.environ,{**req,"WAN_PUBLIC_RELAY_PROFILE":"public-ap-dev","PATH":"/usr/bin"},clear=True):
    profile=m["request"]()
    assert profile["relay_policy"]=="custom" and profile["relay_profile"]=="public-ap-dev"
    assert m["upload_limit"](profile)==2*1024**2 and m["hold_window"](profile)==1800
    assert profile["owned_relay_config_sha256"]==hashlib.sha256(m["PUBLIC_AP_RELAY"]).hexdigest()
    assert "aps1-1" not in json.dumps(profile)
    passed+=1
with patch.dict(os.environ,{**req,"WAN_PUBLIC_RELAY_PROFILE":"public-ap-dev-ready-75","PATH":"/usr/bin"},clear=True):
    profile=m["request"]()
    assert profile["relay_policy"]=="custom" and profile["relay_profile"]=="public-ap-dev-ready-75"
    assert m["upload_limit"](profile)==2*1024**2 and m["hold_window"](profile)==4500
    assert m["hold_window"](profile)-120 >= 3600
    assert not m["public_probe_done"](profile,None,4000000)
    assert not m["public_probe_done"](profile,3000000,3359999)
    assert m["public_probe_done"](profile,3000000,3360000)
    assert profile["owned_relay_config_sha256"]==hashlib.sha256(m["PUBLIC_AP_RELAY"]).hexdigest()
    passed+=1
with patch.dict(os.environ,{**req,"WAN_PUBLIC_RELAY_PROFILE":"public-ap-dev-ready-75","WAN_OWNED_RELAY_CONFIG_FILE":"/synthetic","WAN_OWNED_RELAY_CONFIG_SHA256":"a"*64},clear=True):
    rejects(m["request"])
with patch.dict(os.environ,{**req,"WAN_PUBLIC_RELAY_PROFILE":"unknown-remote"},clear=True):
    rejects(m["request"])
with patch.dict(os.environ,{**req,"WAN_PUBLIC_RELAY_PROFILE":"public-ap-dev","WAN_OWNED_RELAY_CONFIG_FILE":"/synthetic","WAN_OWNED_RELAY_CONFIG_SHA256":"a"*64},clear=True):
    rejects(m["request"])
state["relay_policy"]="custom";state["upload_limit_bps"]=2*1024**2
assert m["observation"](state,"custom",2*1024**2)["prepared_total_bytes"]==8388608
passed+=1
rejects(m["observation"],state,"custom",8*1024**2)
state["relay_policy"]="public";state["upload_limit_bps"]=8*1024**2
with TemporaryDirectory() as td:
    root=Path(td);cfg=root/"owned-relay.cfg"
    raw=b"https://relay.example.test/"
    pin=hashlib.sha256(raw).hexdigest()
    cfg.write_bytes(raw);cfg.chmod(0o600)
    with patch.dict(os.environ,{**req,"WAN_OWNED_RELAY_CONFIG_FILE":str(cfg),"WAN_OWNED_RELAY_CONFIG_SHA256":pin,"PATH":"/usr/bin"},clear=True):
        custom=m["request"]()
        assert custom["relay_policy"]=="custom" and custom["owned_relay_config_sha256"]==pin
        assert str(cfg) not in json.dumps(custom)
        env=m["seed_env"](root,12345,custom)
        assert env["BURNCLOUD_P2P_RELAY_URLS"]==raw.decode("ascii")
        assert "BURNCLOUD_P2P_RELAY_URLS" not in m["seed_env"](root,12345,{})
        passed+=1
        rejects(m["read_owned_relay_config"],cfg,"0"*64)
        cfg.chmod(0o644)
        rejects(m["read_owned_relay_config"],cfg,pin)
        cfg.chmod(0o600)
        link=root/"link";link.symlink_to(cfg)
        rejects(m["read_owned_relay_config"],link,pin)
        cfg.write_bytes(raw+b"\n")
        rejects(m["read_owned_relay_config"],cfg,hashlib.sha256(raw+b"\n").hexdigest())
# Synthetic framing only; openssl validates actual public X.509 at prepare.
pem=b"-----BEGIN CERTIFICATE-----\nYQ==\n-----END CERTIFICATE-----\n"
enc=base64.b64encode(pem).decode("ascii")
digest=hashlib.sha256(pem).hexdigest()
assert m["decode_public_certificate"](enc,digest)==pem
passed+=1
rejects(m["decode_public_certificate"],enc+"\n",digest)
rejects(m["decode_public_certificate"],enc,"0"*64)
rejects(m["decode_public_certificate"],"!"*10,digest)
rejects(m["decode_public_certificate"],"A"*10925,digest)
private_fixture=b"-----BEGIN PRIVATE KEY-----\nYQ==\n-----END PRIVATE KEY-----\n"
rejects(m["decode_public_certificate"],base64.b64encode(private_fixture).decode(),hashlib.sha256(private_fixture).hexdigest())
mixed=pem+pem
rejects(m["decode_public_certificate"],base64.b64encode(mixed).decode(),hashlib.sha256(mixed).hexdigest())
proof={"verified":True,"digest":"sha256:"+"f"*64,"size":42}
m["verify_model_receipt"](proof,"f"*64,42)
passed+=1
rejects(m["verify_model_receipt"],{**proof,"digest":"f"*64},"f"*64,42)
rejects(m["verify_model_receipt"],{**proof,"digest":"sha256:"+"a"*64},"f"*64,42)
rejects(m["verify_model_receipt"],{**proof,"verified":1},"f"*64,42)
rejects(m["verify_model_receipt"],{**proof,"size":42.0},"f"*64,42)
with TemporaryDirectory() as tmp:
    root=Path(tmp)
    assert m["observed_start_phase"](root)=="not-started"
    m["checkpoint"](root,"model-verify")
    assert m["observed_start_phase"](root)=="model-verify"
    (root/"start-phase.json").write_text(json.dumps({"phase":"private-synthetic-not-allowed"}))
    assert m["observed_start_phase"](root)=="unknown"
    passed+=1
    rejects(m["checkpoint"],root,"private-synthetic-not-allowed")
sample["ack_wait_timeouts"]=1
sample["peer_stopped_pieces"]=0
sample["ack_wait_errors"]=0
assert m["observation"](state)["sessions"][0]["ack_wait_timeouts"]==1
passed+=1
sample["ack_wait_timeouts"]=5
rejects(m["observation"],state)
sample["ack_wait_timeouts"]=0
del sample["ack_wait_errors"]
rejects(m["observation"],state)
print(f"{passed} offline physical WAN seed controls passed; no live source or real credential.")
