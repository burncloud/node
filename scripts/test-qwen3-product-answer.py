#!/usr/bin/env python3
"""Actual pinned Qwen3-4B product answer on the official CPU engine.

Independent isolated CPU semantic acceptance only. No GPU, WAN, performance,
durability, or release claim. Retain only locked synthetic accepted input/output; never log failed response contents or thinking text.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sys
import urllib.error
import urllib.request
import runpy
import tempfile
import time

MODEL_SHA = "7485fe6f11af29433bc51cab58009521f205840f5b4ae3a32fa7f92e8534fdf5"
MODEL_BYTES = 2497280256
PROMPT = 'What is 7 times 8? Respond only with one JSON object having the numeric key "answer". No explanation.'
BASE = runpy.run_path(str(Path(__file__).with_name("test-runtime-resilience.py")))
require, Server = BASE["require"], BASE["Server"]


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def shared_request(base, key, name, body):
    request=urllib.request.Request(base+"/v1/chat/completions",data=json.dumps(body).encode(),
        headers={"Content-Type":"application/json","Authorization":"Bearer "+key,
                 "X-BurnCloud-Model-SHA256":"sha256:"+MODEL_SHA})
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request,timeout=180) as response:
            return response.status,json.load(response)
    except urllib.error.HTTPError as error:
        with error:
            return error.code,json.load(error)


def shared_stream(base,key,name,body):
    # Preserve the exact visible string emitted by actual SSE frames. One
    # terminal usage frame and its separate sampled/visible receipt only.
    request=urllib.request.Request(base+"/v1/chat/completions",data=json.dumps(body).encode(),
        headers={"Content-Type":"application/json","Authorization":"Bearer "+key,
                 "X-BurnCloud-Model-SHA256":"sha256:"+MODEL_SHA})
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(request,timeout=180) as response:
        require(response.status==200,"fixed shared SSE request failed")
        raw=response.read(1_048_577)
        require(len(raw)<=1_048_576,"unexpected fixed shared SSE size")
    content=[];usage=[];obs=[];finish=[];done=0;ended=False
    for line in raw.decode("utf-8").splitlines():
        if not line.startswith("data: "):
            continue
        value=line[6:]
        require(not ended,"frame after SSE DONE")
        if value=="[DONE]":
            done+=1;ended=True;continue
        frame=json.loads(value)
        require(frame.get("model")==name and not frame.get("error"),"fixed shared SSE frame rejected")
        for choice in frame["choices"]:
            delta=choice.get("delta",{})
            require(not delta.get("reasoning_content") and not delta.get("thinking"),"fixed SSE reasoning present")
            if delta.get("content") is not None:content.append(delta["content"])
            if choice.get("finish_reason") is not None:finish.append(choice["finish_reason"])
        if frame.get("usage") is not None:
            usage.append(frame["usage"])
            obs.append(frame.get("burncloud_token_observation"))
    require(done==1 and finish==["stop"] and len(usage)==len(obs)==1,"fixed shared SSE terminal shape differs")
    return "".join(content),usage[0],obs[0]


def fixed_token_observation(reply, cap, finish):
    value=reply.get("burncloud_token_observation")
    require(type(value) is dict and set(value)=={"schema","contract","sampled_output_tokens",
            "visible_output_tokens","engine_stop_type"} and value["schema"]==1
            and value["contract"]=="fixed-qwen-visible-text-v1","fixed visible count observation missing")
    require(type(value["sampled_output_tokens"]) is int and 0<value["sampled_output_tokens"]<=cap
            and type(value["visible_output_tokens"]) is int and 0<value["visible_output_tokens"]<=cap
            and value["visible_output_tokens"]==reply["usage"]["completion_tokens"]
            and value["engine_stop_type"] in (("eos","word") if finish=="stop" else ("limit",)),
            "fixed shared sampled and visible token observations differ")
    return value


def write_fixture_key(path, key):
    # Synthetic per-test key only. The real server removes one literal LF,
    # not the two printable characters backslash and n.
    expected=key.encode("ascii") + bytes([10])
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,"wb") as file:
        file.write(expected)
    require(path.read_bytes()==expected, "synthetic Worker key file framing differs")


def failure_category(status, reply):
    # Never include a raw response, URL, key, prompt, model output or path in
    # CI logs. A fixed mapping can distinguish the actual failing boundary.
    error=reply.get("error") if type(reply) is dict else None
    message=error.get("message") if type(error) is dict else None
    code=error.get("code") if type(error) is dict else None
    fixed={
        "invalid or unsupported Worker chat request":"request-validation",
        "Worker authentication required":"worker-authentication",
        "shared Worker is not ready; explicit owner consent and verified resident model required":"worker-not-ready",
        "verified shared model mapping no longer resident":"verified-resident-lost",
        "Worker chat model pin required":"pin-required",
        "invalid or duplicate Worker model SHA-256 pin":"pin-invalid",
        "Worker model digest differs from requested artifact pin":"pin-mismatch",
        "input exceeds context length":"context-limit",
        "official engine truncated the context unexpectedly":"engine-truncated",
        "official completion token accounting mismatch":"engine-token-accounting",
        "official engine exceeded requested token limit":"engine-output-limit",
        "shared usage observation unavailable":"usage-observation",
        "official engine exited":"engine-exited",
    }
    if type(message) is str:
        if message in fixed:
            return fixed[message]
        if re.fullmatch(r"official completion request failed with HTTP [0-9]{3}(?: [A-Za-z ]+)?",message):
            return "official-completion-http"
        if re.fullmatch(r"official engine request failed with HTTP [0-9]{3}(?: [A-Za-z ]+)?",message):
            return "official-engine-http"
    if code in ("worker_artifact_pin_required","worker_artifact_pin_invalid","worker_artifact_pin_mismatch"):
        return code
    return "unclassified-redacted"


def locked_reply(status,reply,name,expected,cap):
    require(type(status) is int and status==200,
            f"synthetic Worker HTTP {status if type(status) is int else 0}: {failure_category(status,reply)}")
    require(type(reply) is dict and reply.get("model")==name,
            "synthetic Worker response model or shape mismatch")
    require(type(reply.get("choices")) is list and len(reply["choices"])==1,"invalid choice count")
    choice=reply["choices"][0];message=choice["message"];raw=message["content"]
    require(message.get("role")=="assistant" and type(raw) is str and not re.search(r"</?think>",raw,re.I)
            and not message.get("reasoning_content") and not message.get("thinking"),
            "visible or separate thinking in shared reply")
    def unique_fields(pairs):
        result=dict(pairs)
        if len(result)!=len(pairs):
            raise ValueError("duplicate synthetic JSON field")
        return result
    def reject_nonfinite(_):
        raise ValueError("non-finite synthetic JSON field")
    try:
        parsed=json.loads(raw,object_pairs_hook=unique_fields,parse_constant=reject_nonfinite)
    except (TypeError,ValueError):
        require(False,"shared raw response was not a JSON object")
    require(type(parsed) is dict and parsed==expected and all(type(parsed[k]) is type(expected[k]) for k in expected),
            "synthetic shared JSON answer differs from locked assertion")
    usage=reply["usage"];used=usage["completion_tokens"];inputs=usage["prompt_tokens"]
    require(type(used) is int and 0<used<=cap and type(inputs) is int and inputs>0
            and usage["total_tokens"]==inputs+used and choice["finish_reason"]=="stop"
            and usage.get("completion_tokens_details",{}).get("reasoning_tokens")==0
            and usage.get("prompt_tokens_details",{}).get("cached_tokens")==0,
            "shared token accounting, limit or finish reason differs")
    return raw,used


def synthetic_controls():
    name="synthetic:4b";expected={"answer":56};count=0
    def response(raw='{"answer":56}', *, model=name, finish="stop", tokens=5, thinking=None):
        return {"model":model,"choices":[{"message":{"role":"assistant","content":raw,"reasoning_content":thinking},"finish_reason":finish}],
                "usage":{"prompt_tokens":12,"completion_tokens":tokens,"total_tokens":12+tokens,
                         "prompt_tokens_details":{"cached_tokens":0},"completion_tokens_details":{"reasoning_tokens":0}}}
    require(locked_reply(200,response(),name,expected,16)==('{"answer":56}',5),"valid synthetic control refused");count+=1
    invalid=[response('{"answer":"56"}'),response('{"answer":56,"answer":56}'),response('{"answer":56,"extra":0}'),
        response('<think>synthetic</think>{"answer":56}'),response(thinking="synthetic"),response(model="wrong"),
        response(tokens=17),response(finish="length"),response('{"answer":true}'),response('{"answer":56} trailing'),response('{"answer":NaN}')]
    for reply in invalid:
        try:
            locked_reply(200,reply,name,expected,16)
        except AssertionError:
            count+=1
        else:
            raise AssertionError("invalid synthetic response passed")
    require(failure_category(400,{"error":{"message":"invalid or unsupported Worker chat request"}})=="request-validation",
            "known synthetic failure classification changed")
    require(failure_category(400,{"error":{"message":"synthetic-secret raw response"}})=="unclassified-redacted",
            "unknown failure leaked raw response")
    require(failure_category(400,{"error":{"message":"official completion request failed with HTTP 400 Bad Request"}})=="official-completion-http",
            "official HTTP classification changed")
    with tempfile.TemporaryDirectory(prefix="synthetic-worker-framing-") as td:
        key=secrets.token_hex(32)
        path=Path(td)/"key"
        write_fixture_key(path,key)
        require(path.stat().st_size==65, "synthetic Worker key file length differs")
    print(f"{count} synthetic locked-answer controls, 3 redaction controls and 1 key-framing control passed; no inference")


def shared_corpus(server, key, name):
    # The key is a single synthetic per-fixture value; no real customer or
    # remote Router account. Only synthetic input/output below is retained.
    deadline=time.monotonic()+5
    worker=None
    log=server.root/f"server-{server.generation}.log"
    while time.monotonic()<deadline:
        require(server.proc.poll() is None,"fixture daemon stopped")
        match=re.search(r"BurnCloud Worker [^\n]*?(http://127\.0\.0\.1:[0-9]+)",log.read_text(errors="replace"))
        if match:
            worker=match.group(1);break
        time.sleep(.1)
    require(worker and worker!=server.base,"authenticated fixture worker unavailable")
    # Validate this fixture’s own generated bytes on the actual protected
    # reader before warmup; failed authentication is not an inference result.
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req=urllib.request.Request(worker+"/v1/models",headers={"Authorization":"Bearer "+key})
    try:
        with opener.open(req,timeout=10) as response:
            identity=json.load(response)
            require(response.status==200 and identity.get("ready") is False and identity.get("data")==[],
                    "shared Worker authentication/readiness preflight differs")
    except urllib.error.HTTPError as error:
        require(False,f"shared Worker authentication preflight HTTP {error.code}")
    activate=server.checked("/api/worker/consent",{"accepting_shared_work":True})
    require(activate.get("ready") is True and activate.get("accepting_shared_work") is True,"verified shared warmup incomplete")
    profile=activate["verified_serving_profile"]["profile"]
    require(profile["schema"]==2 and profile["embedded_template_sha256"]==
            "sha256:57f1fd00f0013a2be96aa79b857391f27e23df5b5f847072b524c897e24d0361"
            and profile["tokenizer_binding_sha256"]=="sha256:"+MODEL_SHA
            and profile["tokenizer_reference_sha256"]==
            "sha256:aeb13307a71acd8fe81861d94ad54ab689df773318809eed3cbe794b4492dae4"
            and profile["shared_output_token_accounting"]=="fixed-qwen-visible-text-v1",
            "actual fixed GGUF template/profile identity differs")
    fixture=Path(__file__).resolve().parent.parent/"scripts/fixtures/qwen3-node-243-visible-reference.json"
    receipt=Path(__file__).resolve().parent.parent/"scripts/fixtures/qwen3-node-243-reference-receipt.json"
    frozen=json.loads(receipt.read_bytes())
    require(sha(receipt)=="d54828093d68190d54b6ab850d965049459ca149ff084fcdd8bc1696433ae21f"
            and sha(fixture)=="f4afd715481032c5930f7afffe2c5ec37e0d226b7b604b767e78c269aca18664"
            and sha(fixture)==frozen["vectors_sha256"] and frozen["artifact_id"]==18369799087
            and frozen["model_sha256"]==MODEL_SHA and frozen["reference_locked_vectors_exact_id_matches"]==8,
            "independent reference fixture identity differs")
    vectors=json.loads(fixture.read_bytes())
    prior_rows=frozen["rows"]
    require(len(vectors)==len(prior_rows)==7,"expected seven synthetic reference rows")
    references={row["case"]:v for row,v in zip(prior_rows,vectors)}
    # Retain the immutable seven historical vectors as controls, but do not
    # demand a particular JSON whitespace from a newly sampled real CPU.
    # Independently re-encode each actual raw response and exact live history
    # with the pinned upstream tokenizer (test-only, no runtime dependency).
    from tokenizers import Tokenizer, __version__ as tokenizer_version
    tokenizer_path=Path(os.environ["BURNCLOUD_TEST_QWEN_TOKENIZER"])
    require(tokenizer_version=="0.22.1" and tokenizer_path.stat().st_size==11422654
            and sha(tokenizer_path)==frozen["tokenizer_sha256"],
            "independent tokenizer version or pin differs")
    tokenizer=Tokenizer.from_file(str(tokenizer_path))
    def reference_ids(messages,raw):
        require(all(type(m) is dict and set(m)=={"role","content"} and
                    m["role"] in ("user","assistant") and type(m["content"]) is str
                    and not re.search(r"<\|[^>]*\|>|</?think>",m["content"],re.I)
                    for m in messages),"invalid closed synthetic reference messages")
        rendered="".join("<|im_start|>"+m["role"]+"\n"+m["content"]+"<|im_end|>\n" for m in messages)
        rendered+="<|im_start|>assistant\n<think>\n\n</think>\n\n"
        return tokenizer.encode(rendered,add_special_tokens=False).ids,tokenizer.encode(raw,add_special_tokens=False).ids
    for vector in vectors:
        ins,outs=reference_ids(vector["messages"],vector["answer"])
        require(ins==vector["input_ids"] and outs==vector["output_ids"],
                "independent tokenizer fails immutable historical IDs")
    def body(messages,tokens=64,**extra):
        return {"model":name,"messages":messages,"temperature":0,"seed":0,"top_p":1,
                "stream":False,"max_tokens":tokens,"response_format":{"type":"json_object"},
                **extra}
    def router_wire(messages, *, stream=False):
        # Router main #181 requests internal usage for SSE; its T06 #184
        # adapter inserts exactly this non-thinking template assertion.
        # Test that actual Node normalizes only these closed assertions,
        # not a user-controlled template or different tokenizer input.
        request=body(messages,stream=stream,service_tier="default",
                     chat_template_kwargs={"enable_thinking":False},modalities=["text"])
        request.pop("response_format")
        if stream: request["stream_options"]={"include_usage":True}
        return request

    def ask(label,messages,expected,router_compatible=False,**extra):
        request=router_wire(messages) if router_compatible else body(messages,**extra)
        status,reply=shared_request(worker,key,name,request)
        raw,used=locked_reply(status,reply,name,expected,request["max_tokens"])
        observation=fixed_token_observation(reply,request["max_tokens"],"stop")
        vector=references[label]
        # Exact user prompts and conversational roles remain locked.
        # Prior assistant responses may differ only in JSON representation;
        # their actual bytes, never a normalized or historical substitute,
        # must enter the independent tokenizer for the next request.
        require(len(messages)==len(vector["messages"]) and all(
            m["role"]==v["role"] and (m["content"]==v["content"] if m["role"]=="user" else
                                     json.loads(m["content"])==json.loads(v["content"]))
            for m,v in zip(messages,vector["messages"])),"locked synthetic history differs")
        ins,outs=reference_ids(messages,raw)
        require(reply["usage"]["prompt_tokens"]==len(ins) and used==len(outs),
                "actual shared usage differs from independently re-encoded raw reference")
        return {"case":label,"input":messages,"output":raw,"output_tokens":used,
                "reported_input_tokens":reply["usage"]["prompt_tokens"],
                "independent_input_tokens":len(ins),"independent_visible_tokens":len(outs),
                "historical_raw_equal":raw==vector["answer"],
                "token_observation":observation,
                "max_tokens":request["max_tokens"],"finish_reason":"stop","pass":True}
    a=[{"role":"user","content":"只输出一个 JSON 对象，键 code 的值是字符串 AMBER731。不要解释。"}]
    b=[{"role":"user","content":"Return only a JSON object with key code and string value BLUE582. No explanation."}]
    cases=[ask("math56",[{"role":"user","content":PROMPT}],{"answer":56},think=False)]
    cases.append(ask("A-zh-first",a,{"code":"AMBER731"}))
    cases.append(ask("B-en-first",b,{"code":"BLUE582"}))
    a2=[*a,{"role":"assistant","content":cases[1]["output"]},{"role":"user","content":"只输出一个 JSON 对象，键 code 的值仍然是刚才提供的代码。"}]
    b2=[*b,{"role":"assistant","content":cases[2]["output"]},{"role":"user","content":"Return only a JSON object with key code and the same code I gave in the previous turn."}]
    cases.append(ask("A-zh-followup",a2,{"code":"AMBER731"}))
    cases.append(ask("B-en-followup",b2,{"code":"BLUE582"}))
    require(all("BLUE582" not in c["output"] for c in (cases[1],cases[3]))
            and all("AMBER731" not in c["output"] for c in (cases[2],cases[4])),
            "synthetic alternating conversation isolation failed")
    # Exact raw synthetic vector from historical #243 plus independent
    # pinned HF tokenizer. Sampled work remains separately observable; no
    # normalization, implicit stop subtraction or actual Router claim.
    reference=ask("router-reference-math56",[{"role":"user","content":"只输出 JSON，answer 为 7×8 的数值。"}],{"answer":56},router_compatible=True)
    vector=references["router-reference-math56"]
    reference_count={"scope":"exact raw synthetic HF reference, not actual Router or billing validation",
        "router_reference_input_tokens":reference["independent_input_tokens"],
        "actual_engine_input_tokens":reference["reported_input_tokens"],"input_count_matches":True,
        "actual_engine_sampled_output_tokens":reference["token_observation"]["sampled_output_tokens"],
        "actual_reported_visible_output_tokens":reference["output_tokens"],
        "router_reference_visible_output_tokens":reference["independent_visible_tokens"],
        "reference_output_comparable":True,"output_count_matches":True}
    cases.append(reference)
    raw,sse_usage,sse_obs=shared_stream(worker,key,name,router_wire(reference["input"],stream=True))
    # Independently prove the actual assembled SSE response, even if the
    # separate real inference chooses different valid JSON whitespace.
    # Never normalize the response or reuse JSON's count for different bytes.
    sse_reply={"model":name,"choices":[{"message":{"role":"assistant","content":raw},
               "finish_reason":"stop"}],"usage":sse_usage,"burncloud_token_observation":sse_obs}
    locked_reply(200,sse_reply,name,{"answer":56},64)
    fixed_token_observation(sse_reply,64,"stop")
    sse_in,sse_out=reference_ids(reference["input"],raw)
    require(sse_usage["prompt_tokens"]==len(sse_in)==reference["reported_input_tokens"]
            and sse_usage["completion_tokens"]==len(sse_out)
            and sse_usage["total_tokens"]==len(sse_in)+len(sse_out),
            "actual fixed SSE visible text independent tokenizer count differs")
    stream_proof={"scope":"actual same-host fixed CPU SSE; no Router, billing or GPU",
        "raw_string_equal":raw==reference["output"],
        "usage_and_sampled_observation_equal":(sse_usage["completion_tokens"]==reference["output_tokens"] and sse_obs==reference["token_observation"]),
        "independent_sse_recount_matches":True,"sse_raw":raw,
        "independent_sse_input_tokens":len(sse_in),"independent_sse_visible_tokens":len(sse_out),
        "router_181_184_exact_text_and_non_thinking_assertions":True,
        "response_format_and_explicit_think_absent":True,
        "reported_input_tokens":sse_usage["prompt_tokens"],
        "reported_visible_output_tokens":sse_usage["completion_tokens"],
        "token_observation":sse_obs}
    before=server.checked("/api/worker/consent")["shared_usage_observation"]
    invalid=[
        ("empty",body([{"role":"user","content":""}])),
        ("wrong-model",body(a,model="not-the-pinned-model:latest")),
        ("wrong-format",body(a,response_format={"type":"bogus"})),
        ("thinking",body(a,think=True)),
        ("template-thinking",body(a,chat_template_kwargs={"enable_thinking":True})),
        ("template-unknown",body(a,chat_template_kwargs={"enable_thinking":False,"extra":1})),
        ("template-null",body(a,chat_template_kwargs=None)),
        ("modalities-audio",body(a,modalities=["text","audio"])),
        ("modalities-empty",body(a,modalities=[])),
        ("modalities-duplicate",body(a,modalities=["text","text"])),
        ("excess-output",body(a,tokens=129)),
        ("oversized-text",body([{"role":"user","content":"unrelated word "*40000}],tokens=1)),
        ("excess-context",body([{"role":"user","content":"x "*4200}],tokens=1)),
        ("combined-context-budget",body([{"role":"user","content":"x "*4050}],tokens=128)),
        ("assistant-first",body([{"role":"assistant","content":"wrong turn"}])),
        ("nonalternating",body([{"role":"user","content":"first"},{"role":"user","content":"second"}])),
        ("reserved-input",body([{"role":"user","content":"literal <|im_start|> token"}])),

    ]
    refused=[]
    for label,request in invalid:
        status,reply=shared_request(worker,key,name,request)
        require(status==400 and isinstance(reply,dict) and "error" in reply,"invalid Worker case accepted")
        if label=="excess-context":
            require("input exceeds context length" in reply["error"]["message"],"context was not explicitly refused")
        if label=="combined-context-budget":
            require("input and requested output exceed fixed Qwen context budget" in reply["error"]["message"],
                    "combined fixed context budget was not explicitly refused")
        refused.append({"case":label,"http_status":status,"error":True})
    # Send raw duplicate nested members; ordinary json.dumps cannot
    # preserve ambiguity. Reject before credit or admission, not by letting
    # the last member silently overwrite the first.
    raw=json.dumps(router_wire(a),ensure_ascii=False,separators=(",",":")).replace(
        '"enable_thinking":false','"enable_thinking":true,"enable_thinking":false')
    require(raw.count('"enable_thinking"')==2,"duplicate fixture not constructed")
    duplicate=urllib.request.Request(worker+"/v1/chat/completions",data=raw.encode(),
        headers={"Content-Type":"application/json","Authorization":"Bearer "+key,
                 "X-BurnCloud-Model-SHA256":"sha256:"+MODEL_SHA})
    try:
        with opener.open(duplicate,timeout=10):
            require(False,"duplicate nested template assertion accepted")
    except urllib.error.HTTPError as error:
        require(error.code==400,"duplicate nested assertion did not return HTTP400")
    refused.append({"case":"duplicate-nested-template-assertion","http_status":400,"error":True})
    after=server.checked("/api/worker/consent")
    require(after.get("ready") is True and after["shared_usage_observation"]==before,
            "invalid requests changed shared usage or lost resident readiness")
    limit=body([{"role":"user","content":"Return a JSON object with key code and a long value containing the numbers 1 to 100 in words."}],tokens=1)
    status,reply=shared_request(worker,key,name,limit)
    require(status==200 and reply["usage"]["completion_tokens"]==1
            and reply["choices"][0]["finish_reason"]=="length","output truncation was not reported as length")
    truncated=reply["choices"][0]["message"]["content"]
    require(type(truncated) is str and not re.search(r"</?think>",truncated,re.I),"unexpected thinking in truncated output")
    limited=fixed_token_observation(reply,1,"length")
    vector=references["truncation-length"]
    ins,outs=reference_ids(limit["messages"],truncated)
    require(limit["messages"]==vector["messages"] and len(outs)==1
            and reply["usage"]["prompt_tokens"]==len(ins)
            and reply["usage"]["completion_tokens"]==len(outs),
            "fixed length raw reference or visible recount differs")
    return {"scope":"actual same-host pinned CPU shared Worker; synthetic A/B request histories only, not independent tenants, GPU or Router",
            "cases":cases,"refusals":refused,"invalid_requests_not_counted":True,"ready_preserved":True,
            "template_sha256":profile["embedded_template_sha256"],"router_reference_observation":reference_count,
            "hard_thinking_disabled":True,"alternate_contexts_independent":True,
            "stream_proof":stream_proof,
            "truncation":{"input":limit["messages"],"output":truncated,
            "reported_input_tokens":reply["usage"]["prompt_tokens"],"output_tokens":1,
            "token_observation":limited,"finish_reason":"length"}}


def main():
    synthetic_controls()
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--binary", required=True, type=Path)
    p.add_argument("--manifest", required=True, type=Path)
    p.add_argument("--source-sha", required=True)
    p.add_argument("--model", required=True, type=Path)
    p.add_argument("--report", required=True, type=Path)
    a = p.parse_args()
    binary = a.binary.resolve(strict=True)
    model = a.model.resolve(strict=True)
    manifest = json.loads(a.manifest.read_text())
    require(manifest["source_sha"] == a.source_sha and manifest["binary_sha256"] == sha(binary),
            "candidate source/binary pin mismatch")
    require(model.stat().st_size == MODEL_BYTES and sha(model) == MODEL_SHA,
            "unexpected pinned Qwen3-4B bytes")
    require(os.environ.get("BURNCLOUD_TEST_OFFICIAL_BUNDLE") and not a.report.exists(),
            "official existing CPU bundle and fresh report required")
    with tempfile.TemporaryDirectory(prefix="qwen3-product-answer-", dir=os.environ.get("RUNNER_TEMP")) as td:
        server = Server(binary, Path(td), 1)
        try:
            name = "qwen3-product:4b"
            key=secrets.token_hex(32)
            key_path=Path(td)/"worker.key"
            write_fixture_key(key_path,key)
            server.env.update(BURNCLOUD_WORKER_PORT="0",BURNCLOUD_WORKER_MODEL=name,
                BURNCLOUD_WORKER_SHA256="sha256:"+MODEL_SHA,BURNCLOUD_WORKER_KEY_FILE=str(key_path),
                BURNCLOUD_WORKER_REQUIRE_MODEL_PIN="true",BURNCLOUD_WORKER_MAX_TOKENS="128")
            server.start()
            require(server.external_engine is not None and server.external_engine["backend"] == "cpu",
                    "official CPU engine not verified")
            server.install(name, model, MODEL_SHA)
            status, answer = server.request("/api/generate", {
                "model": name, "prompt": PROMPT, "think": False,
                "stream": False, "keep_alive": "2m",
                "options": {"num_gpu": 0, "num_predict": 128, "temperature": 0,
                            "seed": 0, "num_ctx": 1024, "num_thread": 4},
            }, timeout=180)
            require(status == 200 and isinstance(answer, dict) and answer.get("done") is True,
                    "product answer request incomplete")
            raw = answer.get("response")
            correct = isinstance(raw, str) and re.fullmatch(r'\{\s*"answer"\s*:\s*56\s*\}', raw.strip()) is not None
            marker = isinstance(raw, str) and re.search(r"</?think>", raw, re.I) is not None
            separate = bool(answer.get("thinking"))
            timings = all(type(answer.get(k)) is int and answer[k] > 0 for k in
                          ("eval_count", "eval_duration", "prompt_eval_count"))
            # Do not strip, repair or replace any generated content. The exact
            # original visible response must already satisfy the fixed answer.
            require(correct and not marker and not separate and timings,
                    "hard non-thinking product answer failed exact raw JSON or timing gate")
            resident = server.checked("/api/ps")["models"]
            require(len(resident) == 1 and resident[0]["digest"] == MODEL_SHA
                    and resident[0]["size_vram"] == 0 and len(server.engine_processes()) == 1,
                    "actual CPU model placement or process identity differs")
            corpus=shared_corpus(server,key,name)
            server.checked("/api/generate", {"model":name, "keep_alive":0, "stream":False})
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                if not server.checked("/api/ps")["models"] and not server.engine_processes():
                    break
                time.sleep(0.2)
            else:
                require(False, "owned CPU engine unload not demonstrated")
            proof = {"result":"pass", "scope":"actual pinned Qwen3-4B CPU product answer and synthetic shared Worker corpus; not GPU, Router or WAN",
                     "source_sha":manifest["source_sha"], "binary_sha256":manifest["binary_sha256"],
                     "weight_sha256":MODEL_SHA,"weight_bytes":MODEL_BYTES,
                     "engine_tag":server.external_engine["tag"],"engine_backend":"cpu",
                     "engine_executable_sha256":server.external_engine["executable_sha256"],
                     "think_false_requested":True,"raw_json_correct":correct,
                     "thinking_marker_visible":marker,"separate_thinking_present":separate,
                     "output_tokens":answer["eval_count"],"actual_cpu_process_verified":True,
                     "unload_proven":True,"shared_corpus":corpus}
            with a.report.open("x") as f:
                json.dump(proof, f, sort_keys=True)
                f.write("\n")
            print("Actual Qwen3-4B hard non-thinking product answer PASS (CPU only)")
        finally:
            server.stop()


if __name__ == "__main__":
    if sys.argv[1:]==["--self-test"]:
        synthetic_controls()
    else:
        main()
