// Local journey entry for the ZT-80 proof: the stand-in for the ORCE journey's HTTP step
// (flows/demonstrator/journey-adapter-config.js, JOURNEY_PARTICIPANT_URL). POST /run with
// {"correlationId": "..."} calls the configured participant backend's POST /demo once and returns
// its answer. The backend is fixed for the life of the process; the reconciler restarts it to change it.
//   JOURNEY_ADDRESS=127.0.0.1:18100 JOURNEY_PARTICIPANT_URL=http://127.0.0.1:18091 node journey.mjs
import http from 'node:http';
import crypto from 'node:crypto';

const backend = new URL(process.env.JOURNEY_PARTICIPANT_URL);
const [host, port] = (process.env.JOURNEY_ADDRESS || '127.0.0.1:18100').split(':');
if (backend.protocol !== 'http:' || backend.hostname !== '127.0.0.1') throw Error('JOURNEY_PARTICIPANT_UNCONFIGURED');

http.createServer(async (req, res) => {
  const send = (status, body) => { res.writeHead(status, {'content-type':'application/json'}); res.end(JSON.stringify(body)); };
  if (req.method !== 'POST' || req.url !== '/run') return send(404, {error:'not found'});
  let raw = '';
  for await (const chunk of req) { raw += chunk; if (raw.length > 4096) return send(413, {error:'too large'}); }
  let correlationId;
  try { ({correlationId} = JSON.parse(raw)); } catch {}
  if (typeof correlationId !== 'string' || !/^[A-Za-z0-9._:-]{1,128}$/.test(correlationId)) return send(400, {error:'correlationId'});
  try {
    const answer = await fetch(new URL('/demo', backend), {method:'POST', signal:AbortSignal.timeout(7000),
      headers:{'content-type':'application/json'}, body:JSON.stringify({requestId:crypto.randomUUID(), correlationId,
        resource:'sample-report', action:'read'})});
    send(200, {status:answer.status, answer:await answer.json()});
  } catch { send(502, {error:'participant unavailable'}); }
}).listen(Number(port), host, () => console.log(JSON.stringify({msg:'journey listening', address:`${host}:${port}`})));
