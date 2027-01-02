import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {existsSync, mkdirSync, readFileSync, realpathSync, statSync, writeFileSync} from 'node:fs';
import {dirname, join, resolve} from 'node:path';
const moduleFile = realpathSync(new URL(import.meta.url));

const root = resolve(dirname(moduleFile),'../..');
const recipe = 'deployment/docker/orce/Dockerfile';
const exception = 'deployment/docker/orce/scan-exception.json';
const workflow = '.github/workflows/ci.yml';
const gate = 'scripts/ci/scan-image.sh';
const sha = value => 'sha256:' + createHash('sha256').update(value).digest('hex');
const digest = value => /^sha256:[a-f0-9]{64}$/.test(value);
const requireThat = (ok, message) => { if (!ok) throw new Error(message); };

function command(exe, args, input) {
  const cmd = spawnSync(exe, args, {cwd:root, input, maxBuffer:64*1024*1024,
    stdio:['pipe','pipe','inherit'], windowsHide:true});
  if (cmd.error) throw cmd.error;
  requireThat(cmd.status === 0, exe + ' did not complete successfully');
  return cmd.stdout;
}
const git = args => command('git', args);
const docker = (args, input) => command('docker', ['--context','default',...args], input);

// Read the active gate as text. Never source scripts from the checkout.
function scannerPin(ci, shell) {
  const calls = ci.match(/^[ \t]*(?:\.\/)?scripts\/ci\/scan-image\.sh[ \t]+.*$/gm) ?? [];
  const inline = [...ci.matchAll(/^[ \t]*(aquasec\/trivy:\d+\.\d+\.\d+(?:@sha256:[a-f0-9]{64})?) image --exit-code 1 --severity HIGH,CRITICAL\b/gm)];
  requireThat(calls.length + inline.length === 1, 'Missing or ambiguous CI scanner command');
  if (inline.length) return {scanner:inline[0][1], scannerSource:workflow};
  requireThat(shell && /^docker run .*"\$trivy_image"\s+image --exit-code 1 --severity HIGH,CRITICAL\b/m
    .test(shell.replace(/\\\r?\n/g, ' ')), 'Unrecognised CI scanner invocation');
  const pins = shell.match(/^trivy_image=.*$/gm) ?? [];
  const scanner = pins[0]?.match(/^trivy_image="(aquasec\/trivy:\d+\.\d+\.\d+@sha256:[a-f0-9]{64})"$/)?.[1];
  requireThat(pins.length === 1 && scanner, 'Missing or ambiguous CI scanner digest');
  return {scanner, scannerSource:gate};
}

// Support the recipe's literal COPY sources, including multi-source lines.
// Reject new context syntax rather than accidentally archiving unrelated files.
function archiveInputs(dockerfile) {
  const inputs = new Set(['.dockerignore', recipe]);
  for (const raw of dockerfile.split(/\r?\n/)) {
    const line = raw.trim();
    if (/^COPY --from=\S+\s/.test(line)) continue;
    if (!/^(?:COPY|ADD|RUN\s+--mount)\b/i.test(line)) continue;
    const parts = line.split(/\s+/);
    requireThat(parts.shift() === 'COPY' && parts.length >= 2 && parts.pop().startsWith('/'),
      'Unsupported image context instruction');
    for (const source of parts) {
      const path = source.replace(/\/$/, '');
      requireThat(path.split('/').every(p => /^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$/.test(p)),
        'Unsupported image context path');
      inputs.add(path);
    }
  }
  return [...inputs];
}

export function inspectInputs(dockerfile, ci, policy, shell = null) {
  requireThat(/^COPY flows\/lifecycle\.json \/data\/lifecycle\.json\s*$/m.test(dockerfile),
    'Unexpected ORCE target. Review the image mapping.');
  const base = dockerfile.match(/^FROM (\S+@sha256:[a-f0-9]{64}) AS orce\s*$/m)?.[1];
  requireThat(base, 'Missing runtime pin. Review the build inputs.');
  // A retired exception is valid. Its historical exclusions are never applied here.
  const expires = policy === null ? null : JSON.parse(policy)?.expires;
  const day = new Date(expires+'T00:00:00Z');
  requireThat(policy === null || (typeof expires === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(expires)
    && Number.isFinite(day.getTime()) && day.toISOString().slice(0,10) === expires), 'Invalid exception date');
  return {target:'ORCE lifecycle', recipe, dockerfileDigest:sha(dockerfile), base,
    ...scannerPin(ci,shell), inputs:archiveInputs(dockerfile), exceptionExpiry:expires,
    exceptionExpired:expires === null ? null : new Date().toISOString().slice(0,10) > expires,
    exclusionsApplied:false};
}

function readInputs(read, exists) {
  return inspectInputs(read(recipe),read(workflow),exists(exception) ? read(exception) : null,
    exists(gate) ? read(gate) : null);
}

export function assess(metadata, report) {
  const imageId = metadata['containerimage.config.digest'];
  const manifestDigest = metadata['containerimage.digest'];
  requireThat(digest(imageId) && digest(manifestDigest), 'Missing build identity');
  requireThat(report.ArtifactType === 'container_image' && report.Metadata?.ImageID === imageId,
    'Scanner did not identify the built image');
  const config = report.Metadata.ImageConfig;
  requireThat(config?.os === 'linux' && config.architecture === 'amd64', 'Unexpected platform');
  requireThat(report.Metadata.OS?.Family && Array.isArray(report.Results) &&
    report.Results.some(r => r.Class === 'os-pkgs'), 'No OS package scan result');
  const counts = {HIGH:0, CRITICAL:0};
  for (const result of report.Results) {
    for (const finding of result.Vulnerabilities ?? []) {
      requireThat(Object.hasOwn(counts, finding.Severity), 'Unexpected scanner severity');
      counts[finding.Severity]++;
    }
  }
  return {imageId, manifestDigest, platform:'linux/amd64', counts,
    outcome:counts.HIGH + counts.CRITICAL === 0 ? 'clear' : 'findings'};
}

function selectedBuilder() {
  const name = process.env.ORCE_REVIEW_BUILDER ?? 'default';
  requireThat(/^[a-zA-Z0-9][a-zA-Z0-9_.-]*$/.test(name), 'Invalid release builder name');
  return name;
}

function check(tree = root) {
  const exists = path => existsSync(join(tree,path));
  const details = readInputs(path => readFileSync(join(tree,path),'utf8'),exists);
  const missing = details.inputs.filter(p => !exists(p));
  const available = (cmd, args) => spawnSync(cmd,args,{stdio:'ignore',timeout:5000,windowsHide:true}).status === 0;
  return {...details, missing, linuxHost:process.platform === 'linux', builder:selectedBuilder(),
    git:available('git',['--version']), buildx:available('docker',['--context','default','buildx','version']),
    dockerExportVerified:false,
    result:'preflight only, no build or scan performed'};
}

// Driver names alone do not prove export support. Require a real scratch
// export on the selected builder, using the same options as the release.
export function exportImage(builder, dir, name, source, run = docker) {
  const archive = join(dir,name+'.tar');
  const probe = name === 'export-probe';
  const metadataFile = join(dir,probe ? 'export-probe.json' : 'build.json');
  run(['buildx','build','--builder',builder,'--platform','linux/amd64','--no-cache',
    '--metadata-file',metadataFile,'--output','type=docker,dest='+archive,
    ...(probe ? ['--network=none'] : ['--pull','-f',recipe]),'-'],
  probe ? 'FROM scratch\nLABEL review="export-probe"\n' : source);
  requireThat(statSync(archive).size > 0, 'Empty Docker export');
  const metadata = JSON.parse(readFileSync(metadataFile,'utf8'));
  requireThat(digest(metadata['containerimage.config.digest']) && digest(metadata['containerimage.digest']),
    'Docker exporter did not return both build digests');
  return metadata;
}

function review(revision, output) {
  requireThat(process.platform === 'linux', 'Use an isolated Linux Docker runner');
  requireThat(/^[a-f0-9]{40}$/.test(revision), 'Supply the full reviewed Git commit');
  requireThat(git(['rev-parse','HEAD']).toString().trim() === revision, 'Checked-out commit differs');
  const read = p => git(['show',revision+':'+p]).toString();
  const details = readInputs(read, p => git(['ls-tree','--name-only',revision,'--',p]).toString().trim() === p);
  const builder = selectedBuilder();
  // Archive only committed inputs. Local kubeconfigs, settings and unrelated UI edits stay out.
  const source = git(['archive','--format=tar',revision,'--',...details.inputs]);
  const dir = resolve(output);
  requireThat(!dir.includes(','), 'Use a directory without commas');
  mkdirSync(dir,{mode:0o700});
  const save = (name, value) => writeFileSync(join(dir,name),JSON.stringify(value,null,2)+'\n',
    {flag:'wx',mode:0o600});
  exportImage(builder,dir,'export-probe');
  const evidence = {...details, revision, builder, dockerExportVerified:true,
    sourceDigest:sha(source), started:new Date().toISOString()};
  save('inputs.json', evidence);
  const metadata = exportImage(builder,dir,'image',source);
  docker(['pull',details.scanner]);
  const scannerId = docker(['image','inspect','--format','{{.Id}}',details.scanner]).toString().trim();
  requireThat(digest(scannerId),'Missing scanner identity');
  const report = JSON.parse(docker(['run','--rm','--pull=never','--mount',
    'type=bind,src='+join(dir,'image.tar')+',dst=/image.tar,readonly',scannerId,
    'image','--input','/image.tar','--scanners','vuln','--severity','HIGH,CRITICAL','--format','json']).toString());
  save('scan.json',report);
  const result = {...evidence,...assess(metadata,report),scannerId,finished:new Date().toISOString()};
  save('summary.json',result);
  console.log(JSON.stringify(result,null,2));
  if (result.outcome === 'findings') process.exitCode = 1;
}

// Older Node releases lack import.meta.main. Stdin has no file to resolve.
const entry = process.argv[1];
if (import.meta.main ?? (entry && entry !== '-' && existsSync(entry) && realpathSync(entry) === moduleFile)) {
  try {
    const args = process.argv.slice(2);
    if (args.length <= 2 && args[0] === '--check') {
      const report = check(args[1] && resolve(args[1]));
      console.log(JSON.stringify(report,null,2));
      if (report.missing.length) process.exitCode = 2;
    }
    else if (args.length === 3 && args[0] === '--run') review(args[1],args[2]);
    else throw new Error('Expected --check [checkout] or --run <full-reviewed-commit> <new-output-directory>');
  } catch (error) {
    console.error('ORCE image review incomplete. '+error.message);
    process.exitCode = 2;
  }
}
