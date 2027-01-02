import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
import {join} from 'node:path';

// Hash the unconfigured release graph. The installer substitutes site-specific
// values later; a running session must still identify the release it loaded.
const slot = /^const FLOW_BUILD_ID = '([0-9a-f]{64})';$/m;
const flow = list => list.find(n => n.id === 'facis-native-identity-engine');
export function stampBuild(list) {
  const identity = flow(list);
  if (!identity || !slot.test(identity.initialize)) throw Error('STARTUP_BUILD_SLOT_MISSING');
  const template = identity.initialize.replace(slot, "const FLOW_BUILD_ID = '';");
  const graph = list.map(node => node === identity ? {...node,initialize:template} : node);
  const digest = createHash('sha256').update(JSON.stringify(graph)).digest('hex');
  identity.initialize = identity.initialize.replace(slot, "const FLOW_BUILD_ID = '" + digest + "';");
  return digest;
}
export function expectedBuild(root=fileURLToPath(new URL('../../', import.meta.url))) {
  const list=JSON.parse(readFileSync(join(root,'flows/demonstrator/current-facis-flows.json'),'utf8'));
  const released = slot.exec(flow(list)?.initialize)?.[1];
  if (!released || stampBuild(list)!==released) throw Error('STARTUP_BUILD_INVALID');
  return released;
}
