// Public TRAIN reads. Only the server chooses the host, path and framework.
const viewer = msg.req?.facis;
const answer = payload => { msg.payload = payload; return msg; };
const fail = code => answer({ok:false,error:{code}});
if (!viewer || viewer.scope !== 'oidc-review' ||
    !['ztd-operator','ztd-observer'].includes(viewer.role)) return fail('UI-NOT-AUTHORISED');
if (['train-create','train-update'].includes(msg.type)) return fail('TRAIN_DIRECT_WRITE_DISABLED');
if (!['train-status','train-read','train-credential'].includes(msg.type)) return fail('INVALID_COMMAND');
const framework = env.get('TRAIN_FRAMEWORK');
const configured = framework === 'trust.facis.cloud';
if (msg.type === 'train-status') return answer({ok:true,data:{train:{
  available:configured ? null : false, configured, canApply:false,
  reasonCode:configured?'TRAIN_READ_CONFIGURED':'TRAIN_FRAMEWORK_UNAVAILABLE'
}}});
if (!configured) return fail('TRAIN_FRAMEWORK_UNAVAILABLE');

const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const label = value => typeof value === 'string' ? value.slice(0,512) : undefined;
function project(data) {
  const observedAt = new Date().toISOString();
  if (msg.type === 'train-credential') {
    const types = Array.isArray(data?.type) ? data.type : [data?.type];
    if (!object(data) || !types.includes('VerifiableCredential')) throw Error();
    return {result:{framework,observedAt,issuer:label(data.issuer?.id ?? data.issuer),
      issuedAt:label(data.issuanceDate ?? data.validFrom),expiresAt:label(data.expirationDate ?? data.validUntil),
      signatureValidation:'Not performed',trustResolution:'Not performed'}};
  }
  const list = data?.TrustServiceStatusList;
  if (!object(list) || list.FrameworkInformation?.FrameworkName?.Name !== framework) throw Error();
  const providers = list.TrustServiceProviderList;
  const entries = providers === undefined ? [] : providers?.TrustServiceProvider;
  if (!Array.isArray(entries) ||
      entries.some(entry => !object(entry) || typeof entry.UUID !== 'string' || !entry.UUID)) throw Error();
  const issuers = [];
  let budget = 0;
  for (const entry of entries) {
    const issuer = {uuid:label(entry.UUID),name:label(entry.TSPName),tradeName:label(entry.TSPTradeName)};
    budget += Buffer.byteLength(JSON.stringify(issuer)) + 1;
    if (budget > 65536) break;
    issuers.push(issuer);
  }
  return {saved:{framework,observedAt,totalIssuers:entries.length,
    displayedIssuers:issuers.length,issuers}};
}

const suffix = msg.type === 'train-credential' ? '/vc/trust-list' : '/trust-list';
const path = '/tspa-service/tspa/v1/' + encodeURIComponent(framework) + suffix;
let request, timer, settled = false;
function finish(payload) {
  if (settled) return;
  settled = true;
  clearTimeout(timer);
  node.send(answer(payload),false);
  node.done();
}
const unavailable = () => finish({ok:false,error:{code:'TRAIN_READ_UNAVAILABLE'}});
try {
  timer = setTimeout(() => { unavailable(); request?.destroy(); },10000);
  request = nodeHTTPS.request({hostname:'tspa.facis.cloud',port:443,path,method:'GET',
    rejectUnauthorized:true,headers:{accept:'application/json, application/vc+ld+json, application/ld+json'}},res=>{
    if (res.statusCode !== 200) { unavailable(); res.destroy(); return; }
    let size = 0;
    const chunks = [];
    res.on('data',chunk=>{
      size += chunk.length;
      if (size > 1024*1024) { unavailable(); res.destroy(); }
      else if (!settled) chunks.push(chunk);
    });
    res.on('aborted',unavailable);
    res.on('error',unavailable);
    res.on('end',()=>{
      if (settled) return;
      try { finish({ok:true,data:{train:project(JSON.parse(Buffer.concat(chunks).toString('utf8')))}}); }
      catch { unavailable(); }
    });
  });
  request.on('error',unavailable);
  request.end();
} catch { unavailable(); }
return;
