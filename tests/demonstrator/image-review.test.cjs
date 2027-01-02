'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const {mkdtempSync, rmSync, writeFileSync} = require('node:fs');
const {tmpdir} = require('node:os');
const {join} = require('node:path');

const moduleReady = import('../../scripts/application/image-review.mjs');
const image = 'sha256:' + 'b'.repeat(64);
const build = {'containerimage.config.digest':image, 'containerimage.digest':'sha256:'+'c'.repeat(64)};
function report() {
  return {ArtifactType:'container_image',
    Metadata:{ImageID:image, ImageConfig:{architecture:'amd64', os:'linux'}, OS:{Family:'alpine'}},
    Results:[{Class:'os-pkgs'}]};
}

test('ORCE review binds the scan to the actual build and platform', async () => {
  const {assess} = await moduleReady;
  assert.equal(assess(build,report()).outcome, 'clear');
  const unrelated = report();
  unrelated.Metadata.ImageID = 'sha256:'+'d'.repeat(64);
  assert.throws(() => assess(build,unrelated), /built image/);
  const wrongPlatform = report();
  wrongPlatform.Metadata.ImageConfig.architecture = 'arm64';
  assert.throws(() => assess(build,wrongPlatform), /platform/);
  assert.throws(() => assess({},report()), /identity/);
});

test('ORCE review distinguishes findings, absent OS results and a completed scan', async () => {
  const {assess} = await moduleReady;
  const findings = report();
  findings.Results[0].Vulnerabilities = [{Severity:'HIGH'}];
  findings.Results.push({Class:'lang-pkgs',Vulnerabilities:[{Severity:'CRITICAL'}]});
  const result = assess(build,findings);
  assert.deepEqual(result.counts,{HIGH:1,CRITICAL:1});
  assert.equal(result.outcome,'findings');
  assert.throws(() => assess(build, {...findings,Results:[]}),/OS package/);
  assert.throws(() => assess(build, {...findings,Results:[findings.Results[1]]}),/OS package/);
});

test('ORCE review refuses an unrecognized image role or missing pin and never imports exclusions', async () => {
  const {inspectInputs} = await moduleReady;
  const source = 'FROM runtime@'+image+' AS orce\nCOPY flows/lifecycle.json /data/lifecycle.json\n';
  const ci = 'aquasec/trivy:0.74.0 image --exit-code 1 --severity HIGH,CRITICAL';
  const policy = JSON.stringify({expires:'2026-12-16',skipDirs:['/opt/upstream']});
  assert.equal(inspectInputs(source,ci,policy).exclusionsApplied,false);
  assert.equal(inspectInputs(source,ci,null).exceptionExpiry,null);
  assert.throws(() => inspectInputs(source.replaceAll('lifecycle','demo'),ci,policy), /target/);
  assert.throws(() => inspectInputs(source.replace('@'+image,''),ci,policy), /pin/);
  assert.throws(() => inspectInputs(source,'',policy), /scanner/);
});

const dockerfile = 'FROM runtime@'+image+' AS orce\nCOPY flows/lifecycle.json /data/lifecycle.json\n';
const ci = '  scripts/ci/scan-image.sh "$(dirname "$dockerfile")" "$image"';
const scanner = 'aquasec/trivy:0.74.0@'+image;
const shell = 'trivy_image="'+scanner+'"\ndocker run --rm "$trivy_image" \\\n  image --exit-code 1 --severity HIGH,CRITICAL "$image"';

test('ORCE review follows the invoked scanner script including its immutable digest', async () => {
  const {inspectInputs} = await moduleReady;
  const inline = 'aquasec/trivy:0.70.0 image --exit-code 1 --severity HIGH,CRITICAL';
  const details = inspectInputs(dockerfile,'# '+inline+'\n'+ci,null,shell.replaceAll('\n','\r\n'));
  assert.equal(details.scanner,scanner);
  assert.equal(details.scannerSource,'scripts/ci/scan-image.sh');
  assert.equal(inspectInputs(dockerfile,inline,null,shell).scanner,'aquasec/trivy:0.70.0');
  assert.throws(() => inspectInputs(dockerfile,ci,null), /scanner/);
  assert.throws(() => inspectInputs(dockerfile,ci,null,shell.replace('@'+image,'')), /digest/);
  assert.throws(() => inspectInputs(dockerfile,ci,null,shell.replace('$trivy_image','$other')), /invocation/);
  assert.throws(() => inspectInputs(dockerfile,ci+'\n'+inline,null,shell), /ambiguous/);
  assert.throws(() => inspectInputs(dockerfile,ci,null,shell+'\n'+shell), /ambiguous/);
});

test('ORCE review reads a real UTC calendar date from each policy and distinguishes a retired exception', async () => {
  const {inspectInputs} = await moduleReady;
  const inspect = expires => inspectInputs(dockerfile,ci,JSON.stringify({expires}),shell);
  assert.equal(inspect('2000-02-29').exceptionExpired,true);
  assert.equal(inspect('2099-12-31').exceptionExpiry,'2099-12-31');
  assert.equal(inspect('2099-12-31').exceptionExpired,false);
  assert.equal(inspectInputs(dockerfile,ci,null,shell).exceptionExpired,null);
  for (const bad of [null,undefined,'2025-02-29','2026-04-31','2026-1-01']) {
    assert.throws(() => inspect(bad), /exception date/);
  }
});

test('ORCE review archives local COPY inputs, excluding build stages and ambiguous paths', async () => {
  const {inspectInputs} = await moduleReady;
  const read = lines => inspectInputs(dockerfile+lines,ci,null,shell).inputs;
  assert.deepEqual(read('COPY --from=helm /out/helm /helm\nCOPY scripts/a.sh scripts/b.json /opt/\nCOPY ui/nodes/x/ /nodes/x/\nCOPY --from=orce / /'),
    ['.dockerignore','deployment/docker/orce/Dockerfile','flows/lifecycle.json','scripts/a.sh','scripts/b.json','ui/nodes/x']);
  for (const bad of ['COPY . /app','COPY ../input /app','COPY scripts/*.sh /opt/','ADD scripts/x /app']) {
    assert.throws(() => read(bad), /context/);
  }
});

test('ORCE export probe uses the selected builder, requires a tar and both build digests', async t => {
  const {exportImage} = await moduleReady;
  const dir = mkdtempSync(join(tmpdir(),'orce-export-'));
  t.after(() => rmSync(dir,{recursive:true,force:true}));
  const simulate = (info,tar) => (args,input) => {
    assert.equal(args[args.indexOf('--builder')+1],'local-release');
    assert.equal(args[args.indexOf('--platform')+1],'linux/amd64');
    assert.equal(args[args.indexOf('--output')+1],'type=docker,dest='+join(dir,'export-probe.tar'));
    assert.ok(args.includes('--network=none'));
    assert.ok(!args.includes('--pull'));
    assert.match(input,/^FROM scratch\n/);
    writeFileSync(args[args.indexOf('--metadata-file')+1],JSON.stringify(info));
    writeFileSync(join(dir,'export-probe.tar'),tar);
  };
  const probe = run => exportImage('local-release',dir,'export-probe',undefined,run);
  assert.throws(() => probe(simulate(build,'')),/Empty Docker export/);
  assert.throws(() => probe(simulate({},'archive')),/both build digests/);
  assert.deepEqual(probe(simulate(build,'archive')),build);
});
