#!/usr/bin/env node
// Exercise the exact shipped owner consent controls in an isolated synthetic
// DOM/HTTP harness, not a network request or physical GPU acceptance.
const fs = require('node:fs');
const path = require('node:path');
const html = fs.readFileSync(path.join(__dirname, '../src/index.html'), 'utf8');
const start = html.indexOf('let ownerSnapshot=null');
const end = html.indexOf('function validOwnerReport(', start);
if (start < 0 || end <= start) throw new Error('exact shared owner controls not found');
const controls = html.slice(start, end);
const before = String.raw`
const nodes=Object.create(null); const $=id=>nodes[id]??=( {hidden:false,disabled:false,textContent:'',open:true} );
const t=s=>s.split('|').at(-1);
let acceptPrompt=true,prompts=[],calls=[],handler;
const confirm=s=>(prompts.push(s),acceptPrompt);
const fetch=async (u,o)=>{calls.push({u,method:o.method,body:o.body?JSON.parse(o.body):null,signal:o.signal});return handler(u,o)};

`;
const after = String.raw`
const pin='sha256:'+'b'.repeat(64),instance='a'.repeat(32);
const report=(revision='0',accepting=false,busy=false)=>({
 scope:'authenticated loopback Worker only; closed on restart or local owner pause',
 accepting_shared_work:accepting,ready:accepting&&!busy,model_pin_required:false,model:'resilience-chat:latest',modality:'chat',
 chat_attempt_capacity:{schema:1,limit:131072,consumed:0,remaining:131072,retire_at_remaining:8192,state:'available'},
 local_deployment_jobs:0,owner_activation_in_progress:busy,owner_activation_guard:busy?null:{schema:1,instance_id:instance,revision,model_sha256:pin},
 owner_shared_lease:accepting?{schema:1,state:'bounded',duration_seconds:1800,remaining_ms:1799000}:{schema:1,state:'closed',duration_seconds:null,remaining_ms:null},
 shared_usage_observation:{schema:1,available:true,reset_on_restart:true,scope:'process-local completed owner-shared engine jobs; not proof of delivery, billing, or payment',chat:{completed_jobs:0,input_tokens:0,output_tokens:0},embedding:{completed_jobs:0,input_tokens:0}}
});
const response=(status,body)=>({status,ok:status>=200&&status<300,json:async()=>body});
let passed=0;function bad(f){const x=report();f(x);assert.equal(validSharedConsent(x),null);passed++}
function good(f){const x=report();f(x);assert.ok(validSharedConsent(x));passed++}
(async()=>{
 good(()=>{});good(x=>x.local_deployment_jobs=2);
 bad(x=>delete x.local_deployment_jobs);bad(x=>x.local_deployment_jobs=-1);bad(x=>x.local_deployment_jobs="1");bad(x=>x.local_deployment_jobs=0.5);
 bad(x=>{x.local_deployment_jobs=1;x.accepting_shared_work=true;});
 good(x=>x.owner_activation_guard.revision='18446744073709551615');
 const heat=(state,temperature_c,limit_c=80,ceiling_c=80)=>({schema:2,limit_c,ceiling_c,state,temperature_c});
 good(x=>x.cuda_thermal_admission=heat('unobserved',null));
 good(x=>x.cuda_thermal_admission=heat('hot',80));
 good(x=>x.cuda_thermal_admission=heat('stale',70));
 good(x=>x.cuda_thermal_admission=heat('safe',59,60,75));
 bad(x=>x.cuda_thermal_admission=heat('safe',59,76,75));
 bad(x=>x.cuda_thermal_admission={...heat('safe',59,60,75),schema:1});
 bad(x=>x.cuda_thermal_admission=heat('safe',59,60,81));
 bad(x=>x.cuda_thermal_admission=heat('safe',39,49,75));

 bad(x=>x.cuda_thermal_admission=heat('hot',79));
 bad(x=>x.cuda_thermal_admission=heat('safe',80));
 bad(x=>x.cuda_thermal_admission=heat('unavailable',0));
 bad(x=>{x.cuda_thermal_admission=heat('safe',70);x.cuda_thermal_admission.raw='private';});
 bad(x=>{x.cuda_thermal_admission=heat('hot',80);x.accepting_shared_work=true;x.ready=true;x.owner_shared_lease={schema:1,state:'manual',duration_seconds:null,remaining_ms:null};});

 good(x=>{x.owner_activation_in_progress=true;x.owner_activation_guard=null});
 bad(x=>delete x.model_pin_required);bad(x=>x.model_pin_required='false');good(x=>x.model_pin_required=true);
 bad(x=>x.scope='other');bad(x=>x.ready=true);bad(x=>x.model='bad\nname');bad(x=>x.modality='other');
 bad(x=>x.owner_activation_in_progress='false');bad(x=>x.owner_activation_in_progress=true);
 bad(x=>x.owner_activation_guard.schema=2);bad(x=>x.owner_activation_guard.instance_id='A'.repeat(32));
 bad(x=>x.owner_activation_guard.model_sha256='sha256:'+'B'.repeat(64));bad(x=>x.owner_activation_guard.revision=0);
 bad(x=>x.owner_activation_guard.revision='00');bad(x=>x.owner_activation_guard.revision='18446744073709551616');
 bad(x=>x.owner_activation_guard.extra='raw');bad(x=>x.owner_activation_guard=null);
 bad(x=>x.model='Library/thing:latest');bad(x=>x.model='model');bad(x=>x.model='registry.ollama.ai/thing:latest');
 const embed=x=>Object.assign(x,{model_pin_required:true,modality:'embedding',chat_attempt_capacity:null,embedding_dimensions:384,embedding_input_token_cap:512,serving_profile_sha256:pin,embedding_recovery_enabled:false});
 good(x=>x.owner_shared_lease={schema:1,state:'expired',duration_seconds:null,remaining_ms:null});
 good(x=>{x.accepting_shared_work=true;x.ready=true;x.owner_shared_lease={schema:1,state:'manual',duration_seconds:null,remaining_ms:null}});
 good(x=>{x.owner_activation_in_progress=true;x.owner_activation_guard=null;x.owner_shared_lease={schema:1,state:'bounded',duration_seconds:1,remaining_ms:500}});
 bad(x=>delete x.owner_shared_lease);bad(x=>x.owner_shared_lease.extra='private');
 bad(x=>delete x.chat_attempt_capacity);bad(x=>x.chat_attempt_capacity.extra='raw');
 bad(x=>x.chat_attempt_capacity.remaining=1);bad(x=>x.chat_attempt_capacity.state='exhausted');
 good(x=>x.chat_attempt_capacity={schema:1,limit:2,consumed:1,remaining:1,retire_at_remaining:1,state:'retire-recommended'});
 good(x=>x.chat_attempt_capacity={schema:1,limit:2,consumed:2,remaining:0,retire_at_remaining:1,state:'exhausted'});
 bad(x=>{x.accepting_shared_work=true;x.ready=true;x.owner_shared_lease={schema:1,state:'manual',duration_seconds:null,remaining_ms:null};x.chat_attempt_capacity={schema:1,limit:2,consumed:2,remaining:0,retire_at_remaining:1,state:'exhausted'}});

 bad(x=>x.owner_shared_lease.duration_seconds=1);
 bad(x=>x.owner_shared_lease={schema:1,state:'bounded',duration_seconds:86401,remaining_ms:100});
 bad(x=>{x.accepting_shared_work=true;x.ready=true;x.owner_shared_lease={schema:1,state:'bounded',duration_seconds:60,remaining_ms:60001}});
 bad(x=>{x.accepting_shared_work=true;x.ready=true;x.owner_shared_lease={schema:1,state:'expired',duration_seconds:null,remaining_ms:null}});
 bad(x=>x.owner_shared_lease={schema:1,state:'bounded',duration_seconds:1800,remaining_ms:1000});
 good(embed);bad(x=>{embed(x);x.model_pin_required=false});bad(x=>{embed(x);x.embedding_dimensions=0});bad(x=>{embed(x);x.embedding_input_token_cap=15});
 bad(x=>{embed(x);x.serving_profile_sha256='bad'});bad(x=>{embed(x);x.embedding_recovery_enabled='false'});
 ownerSnapshot={state:{accepting_new_work:true}}; $('manager').open=true;$('sharedLeaseSeconds').value='1800';renderSharedUsage();
 const localTransfer=report();localTransfer.local_deployment_jobs=2;
 applySharedConsent(localTransfer);renderSharedConsent();
 assert.ok($('sharedConsentState').textContent.includes('Local deployment is running'));
 assert.equal(mayEnableShared(),false);assert.equal($('sharedConsentEnable').disabled,true);
 await setSharedConsent(true);assert.equal(calls.length,0);passed++;
 sharedConsentSnapshot=null;sharedConsentMayBeOpen=false;renderSharedConsent();
 const hot=report();hot.cuda_thermal_admission=heat('hot',80);applySharedConsent(hot);renderSharedConsent();
 assert.ok($('sharedConsentState').textContent.includes('thermal limit reached'));assert.ok($('sharedConsentTarget').textContent.includes('80°C'));
 assert.equal(mayEnableShared(),true);assert.equal(calls.length,0);passed++;
 sharedConsentSnapshot=null;sharedConsentMayBeOpen=false;renderSharedConsent();

 assert.equal(calls.length,0);assert.equal($('sharedConsentControls').hidden,true);passed++;
 const full=report();full.chat_attempt_capacity={schema:1,limit:2,consumed:2,remaining:0,retire_at_remaining:1,state:'exhausted'};
 applySharedConsent(full);renderSharedConsent();
 assert.equal(mayEnableShared(),false);assert.equal($('sharedConsentEnable').disabled,true);
 assert.ok($('sharedConsentState').textContent.includes('Attempt capacity exhausted'));passed++;
 full.accepting_shared_work=true;full.owner_shared_lease={schema:1,state:'manual',duration_seconds:null,remaining_ms:null};
 applySharedConsent(full);renderSharedConsent();assert.equal(mayPauseShared(),true);
 assert.equal(mayEnableShared(),false);passed++;
 sharedConsentSnapshot=null;sharedConsentMayBeOpen=false;renderSharedConsent();

 handler=()=>response(200,report());await readSharedUsage();
 assert.equal(calls.length,1);assert.equal(calls[0].method,'GET');assert.equal(mayEnableShared(),true);passed++;
 $('sharedLeaseSeconds').value='0';assert.equal(mayEnableShared(),false);assert.equal($('sharedLeaseSeconds').disabled,false);$('sharedLeaseSeconds').value='1800';passed++;
 assert.ok(!$('sharedConsentTarget').textContent.includes(instance));assert.ok($('sharedConsentTarget').textContent.includes(pin));passed++;
 acceptPrompt=false;await setSharedConsent(true);assert.equal(calls.length,1);assert.ok(prompts.at(-1).includes(pin));assert.ok(prompts.at(-1).includes('Legacy compatibility: request pin optional'));assert.ok(prompts.at(-1).includes('Maximum sharing minutes (includes verification and warm-up, no renewal): 30'));passed++;
 acceptPrompt=true;handler=()=>response(409,{});await setSharedConsent(true);
 assert.equal(calls.length,2);assert.deepEqual(calls.at(-1).body,{accepting_shared_work:true,expected_owner_guard:report().owner_activation_guard,lease_seconds:1800});
 assert.equal(sharedConsentState,'conflict');assert.equal(sharedUsageSnapshot,null);assert.equal(mayPauseShared(),true);passed++;
 handler=()=>response(200,report('1'));await readSharedUsage();assert.equal(calls.length,3);assert.equal(mayEnableShared(),true);
 ownerSnapshot.state.accepting_new_work=false;assert.equal(mayEnableShared(),false);ownerSnapshot.state.accepting_new_work=true;passed++;
 let lateResolve;handler=(u,o)=>JSON.parse(o.body).accepting_shared_work?new Promise(r=>lateResolve=r):response(200,report('3'));
 const enable=setSharedConsent(true);assert.equal(sharedConsentAction.kind,'enable');assert.equal(mayPauseShared(),true);
 const pause=setSharedConsent(false);await pause;assert.equal(calls.at(-2).signal.aborted,true);
 assert.deepEqual(calls.at(-1).body,{accepting_shared_work:false});assert.equal(sharedConsentState,'paused');assert.equal(sharedConsentSnapshot.accepting,false);
 lateResolve(response(200,report('2',true)));await enable;assert.equal(sharedConsentSnapshot.accepting,false);assert.equal(sharedConsentState,'paused');passed++;
 handler=()=>response(200,report('4',false,true));await readSharedUsage();assert.equal(mayEnableShared(),false);assert.equal(mayPauseShared(),true);passed++;
 handler=()=>response(200,report('5'));await readSharedUsage();let finish;
 handler=()=>new Promise(r=>finish=r);const closing=setSharedConsent(true);ownerEpoch++;$('manager').open=false;resetSharedUsage();
 finish(response(200,report('6',true)));await closing;assert.equal(sharedConsentSnapshot,null);assert.equal(sharedConsentState,'unknown');assert.equal(sharedConsentMayBeOpen,true);
 $('manager').open=true;assert.equal(mayPauseShared(),true);passed++;
 handler=()=>response(200,report('7'));await setSharedConsent(false);assert.equal(sharedConsentMayBeOpen,false);assert.equal(sharedConsentState,'paused');passed++;
 handler=()=>response(200,report('8'));await readSharedUsage();$('sharedLeaseSeconds').value='900';
 handler=()=>response(200,report('9',true));await setSharedConsent(true);
 assert.equal(calls.at(-1).body.lease_seconds,900);assert.equal(sharedConsentState,'unknown');assert.equal(sharedConsentMayBeOpen,true);passed++;
 handler=()=>response(200,report('10'));await readSharedUsage();
 handler=()=>response(200,{...report('11',true),owner_shared_lease:{schema:1,state:'bounded',duration_seconds:900,remaining_ms:899000}});await setSharedConsent(true);
 assert.equal(sharedConsentState,'enabled');assert.ok($('sharedLeaseStatus').textContent.includes('Remaining at observation'));assert.equal(sharedConsentSnapshot.lease.duration,900);passed++;
 handler=()=>response(200,{...report('12'),owner_shared_lease:{schema:1,state:'expired',duration_seconds:null,remaining_ms:null}});await readSharedUsage();
 assert.equal(mayEnableShared(),true);assert.equal(sharedConsentSnapshot.lease.state,'expired');assert.ok($('sharedLeaseStatus').textContent.includes('expired'));passed++;
 handler=()=>response(200,{shared_usage_observation:{schema:1,available:true,chat:{completed_jobs:'sensitive-text'}}});await readSharedUsage();
 assert.equal(sharedUsageSnapshot,null);assert.equal(sharedConsentSnapshot,null);assert.ok(!$('sharedUsageState').textContent.includes('sensitive-text'));passed++;
 // Only a freshly guarded, explicit lower-only selection is sent.
 const thermalClosed=report('13');thermalClosed.cuda_thermal_admission=heat('unobserved',null,70,75);
 handler=()=>response(200,thermalClosed);await readSharedUsage();
 assert.equal($('sharedThermalChoice').hidden,false);assert.equal($('sharedThermalLimit').disabled,false);
 assert.equal($('sharedThermalLimit').value,'70');assert.equal($('sharedThermalLimit').max,'75');passed++;
 const beforeThermal=calls.length;
 for(const badValue of ['76','49','60.5','060','','1e2']){
   $('sharedThermalLimit').value=badValue;assert.equal(mayEnableShared(),false);await setSharedConsent(true);
   assert.equal(calls.length,beforeThermal);passed++;
 }
 $('sharedThermalLimit').value='60';assert.equal(mayEnableShared(),true);acceptPrompt=false;
 await setSharedConsent(true);assert.equal(calls.length,beforeThermal);
 assert.ok(prompts.at(-1).includes('60°C / configured maximum 75°C'));passed++;
 acceptPrompt=true;
 const thermalOpen={...report('14',true),owner_shared_lease:{schema:1,state:'bounded',duration_seconds:900,remaining_ms:899000},
  cuda_thermal_admission:heat('safe',59,60,75)};
 handler=()=>response(200,thermalOpen);await setSharedConsent(true);
 assert.deepEqual(calls.at(-1).body,{accepting_shared_work:true,expected_owner_guard:thermalClosed.owner_activation_guard,
   lease_seconds:900,cuda_thermal_limit_c:60});
 assert.equal(sharedConsentState,'enabled');assert.equal($('sharedThermalLimit').disabled,true);
 assert.equal($('sharedThermalLimit').value,'60');assert.equal(mayEnableShared(),false);passed++;
 const closedAgain={...report('15'),cuda_thermal_admission:heat('hot',60,60,75)};
 handler=()=>response(200,closedAgain);await setSharedConsent(false);
 assert.deepEqual(calls.at(-1).body,{accepting_shared_work:false});
 assert.equal(sharedConsentState,'paused');assert.equal($('sharedThermalLimit').value,'60');passed++;
 handler=()=>response(200,closedAgain);await readSharedUsage();
 $('sharedThermalLimit').value='55';
 // A successful-looking result with a different effective limit may not
 // be acknowledged as our authorization. Only explicit pause can follow.
 handler=()=>response(200,{...thermalOpen,cuda_thermal_admission:heat('safe',59,60,75)});
 await setSharedConsent(true);assert.equal(calls.at(-1).body.cuda_thermal_limit_c,55);
 assert.equal(sharedConsentState,'unknown');assert.equal(mayPauseShared(),true);passed++;
 assert.ok(calls.every(c=>c.u==='/api/worker/consent'));console.log('PASS',passed,'exact guard and explicit browser-control state/race tests (synthetic DOM/HTTP)');
})().catch(e=>{console.error(e);process.exitCode=1});

`;
new Function('assert', before + controls + after)(require('node:assert/strict'));

// Use the exact shipped HTTP error decoder and localized starter recovery
// mapper. An unrecognized code or raw detail must not become a user hint.
const apiStart=html.indexOf('async function api('),apiEnd=html.indexOf('async function stream(',apiStart);
const mapStart=html.indexOf('function starterAcquisitionError('),mapEnd=html.indexOf('async function starterPeerFetch(',mapStart);
if(apiStart<0||apiEnd<=apiStart||mapStart<0||mapEnd<=mapStart)throw new Error('starter recovery boundary unavailable');
const recoveryTest=String.raw`
let result,language='en';
const t=s=>s.split('|')[language==='en'?1:0];
const fetch=async()=>({status:result.status,ok:false,text:async()=>JSON.stringify(result.body)});
(async()=>{
 let cases=0;
 const observe=async(status,body,expected,forbidden)=>{
  result={status,body};
  let error;
  try{await api('p2p/fetch',{},'POST')}catch(e){error=e}
  assert.ok(error instanceof Error);
  assert.equal(error.httpStatus,status);
  const hint=starterAcquisitionError(error);
  assert.ok(hint.includes(expected));
  if(forbidden)assert.ok(!hint.includes(forbidden));
  cases++;
 };
 const known='shared_activation_or_intake_active', secret='private source canary';
 await observe(409,{error:secret,code:known},'Pause sharing and wait for closure',secret);
 language='zh';
 await observe(409,{error:secret,code:known},'请先暂停共享并等待关闭',secret);
 language='en';
 await observe(400,{error:secret,code:known},'Authorized P2P download not confirmed',secret);
 await observe(409,{error:secret,code:known+'-extra'},'Authorized P2P download not confirmed',secret);
 await observe(409,{error:secret,code:{private:secret}},'Authorized P2P download not confirmed',secret);
 await observe(409,{error:secret},'Authorized P2P download not confirmed',secret);
 await observe(507,{error:'insufficient model cache storage; retain verified pieces and free space before retrying'},'Insufficient model cache storage');
 await observe(409,{error:'another transfer is active for this weight; observe its progress before retrying'},'already has an active download');
 await observe(400,{error:'peer ticket does not match independent GGUF pin'},'does not match pinned starter');
 console.log('PASS',cases,'exact typed bilingual starter recovery controls (synthetic HTTP)');
})().catch(e=>{console.error(e);process.exitCode=1});
`;
new Function('assert',html.slice(apiStart,apiEnd)+html.slice(mapStart,mapEnd)+recoveryTest)(require('node:assert/strict'));


// Exact bilingual peer failure mapper: no raw private details for either
// typed or unknown failure codes. HTTP/NDJSON framing is covered by the
// native isolated source and Chromium route tests.
{
  const assert=require('node:assert/strict');
  const from=html.indexOf('function peerFetchError(');
  const to=html.indexOf('// The Node exposes a conservative recent window',from);
  assert(from>=0&&to>from);
  let lang='en';
  const t=value=>value.split('|')[lang==='en'?1:0];
  const map=new Function('t',html.slice(from,to)+';return peerFetchError')(t);
  let count=0;
  for(const [code,en,zh] of [
    ['source-refused','A source refused','来源已拒绝'],
    ['source-unreachable','No authorized source','未找到可访问'],
    ['source-exhausted','All available source recovery attempts','所有可用来源的恢复尝试已耗尽'],
    ['integrity-rejected','Integrity verification failed','数据完整性校验失败'],
    ['cache-entry-refused','Unsafe local cache entry','本机缓存路径不安全'],
    ['insufficient-storage','Insufficient model cache storage','模型缓存磁盘空间不足'],
    ['unknown-code','Download not confirmed','下载未确认完成']
  ]) {
    for(const language of ['en','zh']){
      lang=language;
      const msg=map({message:'private-synthetic-address',errorCode:code},'direct');
      assert(msg.includes(lang==='en'?en:zh));
      assert(!msg.includes('private-synthetic'));
      count++;
    }
  }
  console.log('PASS',count,'typed bilingual peer failure redaction controls');
}
