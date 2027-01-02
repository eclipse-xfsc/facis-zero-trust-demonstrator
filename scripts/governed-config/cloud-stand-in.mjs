// The documented local stand-in for the protected resource's cloud-api adapter (docs/api-dock.md):
// HTTPS, answers GET /repos/eclipse-xfsc/facis-zero-trust-demonstrator/pulls as the GitHub REST API's
// list operation does, only with the bearer token from TOKEN_FILE. Used when no read-only GitHub
// token file is available.
//   STAND_IN_ADDRESS=127.0.0.1:18443 CERT=cert.pem KEY=key.pem TOKEN_FILE=token node cloud-stand-in.mjs
import https from 'node:https';
import fs from 'node:fs';

const [host, port] = (process.env.STAND_IN_ADDRESS || '127.0.0.1:18443').split(':');
const sha = n => n.toString(16).padStart(40, '0');
const pulls = Array.from({length:7}, (_, i) => ({number:100 + i, state:'open',
  html_url:`https://github.com/eclipse-xfsc/facis-zero-trust-demonstrator/pull/${100 + i}`, head:{sha:sha(2 * i + 1)}, base:{sha:sha(2 * i + 2)}}));
https.createServer({cert:fs.readFileSync(process.env.CERT), key:fs.readFileSync(process.env.KEY)}, (req, res) => {
  const token = fs.readFileSync(process.env.TOKEN_FILE, 'utf8').trim();
  const ok = req.method === 'GET' && req.url === '/repos/eclipse-xfsc/facis-zero-trust-demonstrator/pulls?state=open&per_page=100';
  const status = !ok ? 404 : req.headers.authorization !== `Bearer ${token}` ? 401 : 200;
  console.log(JSON.stringify({at:new Date().toISOString(), method:req.method, url:req.url, status}));
  res.writeHead(status, {'content-type':'application/json'});
  res.end(JSON.stringify(status === 200 ? pulls : {message:status === 401 ? 'Bad credentials' : 'Not Found'}));
}).listen(Number(port), host);
