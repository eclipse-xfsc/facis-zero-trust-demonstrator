// Maintain the installable export and per-tab exports without reordering nodes.
import { readFileSync, writeFileSync } from 'node:fs';
import {stampBuild} from './flow-build.mjs';
import { isDeepStrictEqual } from 'node:util';
const base = new URL('../../flows/demonstrator/', import.meta.url);
const file = name => new URL(name, base);
const read = name => readFileSync(file(name), 'utf8').replace(/\r\n/g, '\n');
const parse = name => JSON.parse(read(name));
const out = new Map();
const apply = process.argv[2] === '--write';
if (process.argv.length !== 3 || (!apply && process.argv[2] !== '--check')) {
  throw Error('Usage: node scripts/application/sync-flows.mjs --check | --write');
}
const boot = 'identity-on-start.js';
const adapter = read('governed-config.js');
const end = /\nexport \{ createGovernedConfig \};\s*$/;
if (!end.test(adapter)) throw Error('Unexpected governed config export');
const marker = /\/\/ BEGIN embedded governed-config\.js\n[\s\S]*?\/\/ END embedded governed-config\.js\n/;
const identity = read(boot);
if (!marker.test(identity)) throw Error('Missing governed config source marker');
out.set(boot, identity.replace(marker, () => '// BEGIN embedded governed-config.js\n' +
  adapter.replace(end, '\n') + '// END embedded governed-config.js\n'));
const bindings = new Map([
  ['facis-connector-run', {func:'connector-flow-run.js'}],
  ['facis-native-identity-engine', {func:'identity-on-message.js', initialize:boot, finalize:'identity-on-stop.js'}],
  ['facis-native-security-feed', {func:'security-feed-on-message.js', initialize:'security-feed-on-start.js', finalize:'security-feed-on-stop.js'}],
  ['facis-native-ui-files', {func:'ui-installer.js'}],
  ...['journey-adapter-config','journey-sample-fixtures','journey-engine','journey-http-failure',
      'journey-validate-response','journey-http-complete','participant-runtime','train-runtime'].map(id => [id, {func:id+'.js'}])
]);
const nodes = new Map();
const encode = value => JSON.stringify(value, null, 2) + '\n';
const combined = 'current-facis-flows.json';
const current = parse(combined);
const previous = new Map(current.map(n => [n.id, n]));
for (const part of ['application-interface','connector-adapter-flow','identity_flow','journey_flow','system_flow','train_flow','ui-install']) {
  const name = part + '.json';
  const list = parse(name);
  for (const n of list) {
    if (!n.id || nodes.has(n.id)) throw Error('Duplicate or absent ID in ' + name);
    const fields = bindings.get(n.id) || {};
    const metadata = obj => Object.fromEntries(Object.entries(obj).filter(([k]) => !(k in fields)));
    if (!previous.has(n.id) || !isDeepStrictEqual(metadata(n),metadata(previous.get(n.id)))) {
      throw Error('Reconcile non-source changes manually for ' + n.id);
    }
    for (const [field,source] of Object.entries(fields)) {
      if (typeof n[field] !== 'string') throw Error('Missing ' + field + ' in ' + n.id);
      n[field] = out.get(source) ?? read(source);
    }
    nodes.set(n.id,n);
    bindings.delete(n.id);
  }
  out.set(name,encode(list));
}
if (bindings.size || nodes.size !== current.length || previous.size !== current.length) throw Error('Unmatched nodes or bindings');
const graph=current.map(n => nodes.get(n.id));
stampBuild(graph);
out.set(boot,nodes.get('facis-native-identity-engine').initialize);
out.set('identity_flow.json',encode(parse('identity_flow.json').map(n=>nodes.get(n.id))));
out.set(combined,encode(graph));
const changes = [...out].filter(([name,value]) => value !== read(name));
if (changes.length && !apply) throw Error('Out of sync: ' + changes.map(([name]) => name).join(', '));
for (const [name,value] of changes) writeFileSync(file(name),value);
console.log(nodes.size + ' nodes checked, ' + changes.length + ' files updated.');
