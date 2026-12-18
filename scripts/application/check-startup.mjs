// Read-only check from a network that can reach the configured public HTTPS origin.
// The runtime and the installer may have different process namespaces and Node versions.
import fs from 'node:fs';
import {pathToFileURL} from 'node:url';
import {setTimeout as sleep} from 'node:timers/promises';
const moduleFile = fs.realpathSync(new URL(import.meta.url));

async function boundedBody(response, limit) {
  const chunks = [];
  let bytes = 0;
  for await (const chunk of response.body) {
    bytes += chunk.length;
    if (bytes > limit) return null;
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

export async function checkStartup(config, {
  timeoutMs = 120000, releaseRoot, request = fetch, now = () => performance.now(), wait = sleep
} = {}) {
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 900000) throw Error('STARTUP_TIMEOUT_INVALID');
  if (!config?.origin) throw Error('STARTUP_ORIGIN_REQUIRED');
  // A preserved file symlink may have no sibling modules in the launch directory.
  const source = pathToFileURL(moduleFile);
  const {expectedBuild} = await import(new URL('./flow-build.mjs',source));
  const {applicationOrigin,releaseAssets} = await import(new URL('./install.mjs',source));
  const origin = applicationOrigin(config);
  const assets = releaseAssets(releaseRoot);
  const buildId=expectedBuild(releaseRoot);
  const start = now(), deadline = start + timeoutMs;
  const observations = [];
  const checked = async (route, status, maxBytes) => {
    const remaining = Math.ceil(deadline - now());
    if (remaining <= 0) throw Error('STARTUP_DEADLINE');
    const response = await request(origin + route, {
      method:'GET', redirect:'error', credentials:'omit', cache:'no-store',
      signal:AbortSignal.timeout(Math.min(remaining,10000))
    });
    if (response.status !== status) {
      await response.body?.cancel();
      return null;
    }
    if (status===401 && response.headers.get('x-facis-flow-build')!==buildId) {
      await response.body?.cancel();
      throw Error('STARTUP_FLOW_MISMATCH');
    }
    return boundedBody(response,maxBytes);
  };
  while (now() < deadline) {
    const attempt = {elapsedMs:Math.round(now()-start),check:'session'};
    observations.push(attempt);
    try {
      const body = await checked('/dev/ztd/api/session',401,4096);
      const session = body && JSON.parse(body);
      if (session?.state !== 'logged out' || session?.error?.code !== 'LOGGED_OUT') {
        throw Error('STARTUP_SESSION_UNAVAILABLE');
      }
      for (const [file,expected] of assets) {
        attempt.check = file;
        const actual = await checked('/dev/facis-demo/' + file,200,expected.length);
        if (!actual?.equals(expected)) throw Error('STARTUP_ASSET_MISMATCH');
      }
      if (now() > deadline) throw Error('STARTUP_DEADLINE');
      attempt.check = 'ready';
      return {ready:true,buildId,assets:assets.length,elapsedMs:Math.round(now()-start),observations};
    } catch (error) {
      // Avoid exposing request URLs, response content or raw runtime errors in release logs.
      attempt.reason = ['STARTUP_DEADLINE','STARTUP_FLOW_MISMATCH','STARTUP_SESSION_UNAVAILABLE','STARTUP_ASSET_MISMATCH']
        .includes(error.message) ? error.message : 'STARTUP_REQUEST_FAILED';
    }
    const remaining = deadline - now();
    if (remaining > 0) await wait(Math.min(remaining,2000));
  }
  return {ready:false,code:'STARTUP_TIMEOUT',elapsedMs:Math.round(now()-start),observations};
}

// Older Node releases lack import.meta.main. Stdin has no file to resolve.
const entry = process.argv[1];
if (import.meta.main ?? (entry && entry !== '-' && fs.existsSync(entry) && fs.realpathSync(entry) === moduleFile)) {
  try {
    const [configFile,option,...extra] = process.argv.slice(2);
    if (!configFile || extra.length || (option !== undefined && !/^--timeout-ms=\d+$/.test(option))) {
      throw Error('STARTUP_USAGE');
    }
    const config = JSON.parse(fs.readFileSync(configFile,'utf8'));
    const result = await checkStartup(config,{timeoutMs:option ? Number(option.slice(13)) : undefined});
    console.log(JSON.stringify(result));
    if (!result.ready) process.exitCode = 1;
  } catch (error) {
    const code = /^(STARTUP|INSTALL)_[A-Z_]+$/.test(error.message) ? error.message : 'STARTUP_CONFIG_OR_RELEASE_INVALID';
    console.error(JSON.stringify({ready:false,code}));
    process.exitCode = 1;
  }
}
