const test = require('node:test');
const assert = require('node:assert/strict');
const { evaluate } = require('../src/engine');
const { sha256, canonicalJson } = require('../src/canonical');

// Ίδιο σχήμα με το baseline manifest της πλατφόρμας των workstations (με το token ως αρχείο από Secret)
const basePod = () => ({
  apiVersion: 'v1',
  kind: 'Pod',
  metadata: { name: 'workstation-test-0001', labels: { app: 'workstation-test-0001', 'managed-by': 'thesis-manager' } },
  spec: {
    containers: [{
      name: 'workspace',
      image: 'workstation-profile:developer',
      ports: [{ containerPort: 3000 }],
      volumeMounts: [{ name: 'workstation-token', mountPath: '/run/workstation', readOnly: true }],
    }],
    volumes: [{ name: 'workstation-token', secret: { secretName: 'workstation-test-0001-token', defaultMode: 0o444 } }],
  },
});
const PLATFORM = 'writable=/home/workspace, /tmp';
const on = (params) => [{ id: 'A.8.12', enabled: true, ...(params !== undefined ? { params } : {}) }];
const OFF = [{ id: 'A.8.12', enabled: false, changed_by: 'admin@example.com', changed_at: '2026-11-30T12:00:00Z', params: PLATFORM }];
const rule = (report) => report.rules.find((r) => r.rule === 'A.8.12');
const check = (report, id) => rule(report).checks.find((c) => c.check === id);
const withSecretEnv = () => {
  const pod = basePod();
  pod.spec.containers[0].env = [{ name: 'DB_PASSWORD', valueFrom: { secretKeyRef: { name: 'db', key: 'password' } } }];
  return pod;
};

test('baseline Pod: A.8.12 ON makes the root file system read-only and adds the writable folders of the profile', () => {
  const input = basePod();
  const { report, manifest } = evaluate({ manifest: input, rules: on(PLATFORM) });
  assert.equal(report.decision, 'ALLOW');
  assert.equal(rule(report).outcome, 'REMEDIATED');
  const c = manifest.spec.containers[0];
  assert.equal(c.securityContext.readOnlyRootFilesystem, true);
  assert.deepEqual(c.volumeMounts, [
    { name: 'workstation-token', mountPath: '/run/workstation', readOnly: true },
    { name: 'a812-writable-0', mountPath: '/home/workspace' },
    { name: 'a812-writable-1', mountPath: '/tmp' },
  ]);
  assert.deepEqual(manifest.spec.volumes.slice(1), [{ name: 'a812-writable-0', emptyDir: {} }, { name: 'a812-writable-1', emptyDir: {} }]);
  const ro = check(report, 'A812-1');
  assert.deepEqual([ro.status, ro.target, ro.before, ro.after], ['REMEDIATED', 'spec.containers[0].securityContext.readOnlyRootFilesystem', null, true]);
  assert.equal(check(report, 'CIS-5.4.1').status, 'PASS', 'the token of the platform is a file, not an environment variable');
  assert.deepEqual(rule(report).parameters, { source: 'platform', writable: ['/home/workspace', '/tmp'] });
  assert.equal(input.spec.containers[0].securityContext, undefined, 'input manifest is not mutated');
});

test('baseline Pod: A.8.12 OFF leaves the manifest unchanged and records the violation as not enforced', () => {
  const input = basePod();
  const { report, manifest } = evaluate({ manifest: input, rules: OFF });
  assert.deepEqual(manifest, input);
  assert.equal(report.manifest.sha256_before, report.manifest.sha256_after, 'nothing is added, not even empty objects');
  assert.equal(rule(report).outcome, 'DISABLED_VIOLATIONS_FOUND');
  assert.equal(rule(report).setting_changed_by, 'admin@example.com');
  assert.equal(check(report, 'A812-1').status, 'VIOLATION_NOT_ENFORCED');
  assert.equal(check(report, 'CIS-5.4.1').status, 'PASS');
  assert.equal(check(report, 'A812-2').status, 'PASS');
});

test('a read-only container is compliant; an explicit readOnlyRootFilesystem: false is blocked', () => {
  const ok = basePod();
  ok.spec.containers[0].securityContext = { readOnlyRootFilesystem: true };
  const r1 = evaluate({ manifest: ok, rules: on(PLATFORM) });
  assert.equal(rule(r1.report).outcome, 'COMPLIANT');
  assert.deepEqual(r1.manifest, ok, 'no volumes are added when the container is already read-only');

  const bad = basePod();
  bad.spec.containers[0].securityContext = { readOnlyRootFilesystem: false };
  const r2 = evaluate({ manifest: bad, rules: on(PLATFORM) });
  assert.equal(r2.report.decision, 'DENY');
  assert.equal(check(r2.report, 'A812-1').status, 'BLOCKED');
  assert.match(check(r2.report, 'A812-1').reason, /writable root file system/);
  assert.equal(r2.manifest.spec.containers[0].securityContext.readOnlyRootFilesystem, false, 'an explicit choice is never changed silently');
});

test('secrets as environment variables are blocked (env and envFrom), also with the rule OFF they are reported', () => {
  const pod = withSecretEnv();
  pod.spec.containers[0].envFrom = [{ secretRef: { name: 'api-keys' } }, { configMapRef: { name: 'settings' } }];
  const { report } = evaluate({ manifest: pod, rules: on(PLATFORM) });
  assert.equal(report.decision, 'DENY');
  const found = rule(report).checks.filter((c) => c.check === 'CIS-5.4.1');
  assert.deepEqual(found.map((c) => [c.status, c.target]), [
    ['BLOCKED', 'spec.containers[0].env[0]'],
    ['BLOCKED', 'spec.containers[0].envFrom[0]'],
  ]);
  assert.match(found[0].reason, /Secret "db" is passed as an environment variable/);
  assert.equal(found[0].before, 'DB_PASSWORD ← secret db');

  const off = evaluate({ manifest: withSecretEnv(), rules: OFF });
  assert.equal(off.report.decision, 'ALLOW');
  assert.equal(check(off.report, 'CIS-5.4.1').status, 'VIOLATION_NOT_ENFORCED');
});

test('secrets in plain text are blocked and their value never reaches the report', () => {
  const pod = basePod();
  pod.spec.containers[0].env = [{ name: 'DB_PASSWORD', value: 'hunter2-not-real' }, { name: 'github_token', value: 'x' }, { name: 'PWD', value: '/home/workspace' }, { name: 'API_KEY', value: '' }];
  const { report } = evaluate({ manifest: pod, rules: on(PLATFORM) });
  assert.equal(report.decision, 'DENY');
  const found = rule(report).checks.filter((c) => c.check === 'A812-2');
  assert.deepEqual(found.map((c) => [c.status, c.target]), [['BLOCKED', 'spec.containers[0].env[0].value'], ['BLOCKED', 'spec.containers[0].env[1].value']], 'PWD and empty values are not secrets');
  assert.match(found[0].reason, /"DB_PASSWORD" holds a secret in plain text/);
  assert.ok(!JSON.stringify(report).includes('hunter2-not-real'), 'the secret value is not written to the evidence');
});

test('plain environment variables and ConfigMaps are not secrets and pass', () => {
  const pod = basePod();
  pod.spec.containers[0].env = [{ name: 'TZ', value: 'UTC' }, { name: 'MODE', valueFrom: { configMapKeyRef: { name: 'c', key: 'k' } } }];
  const { report } = evaluate({ manifest: pod, rules: on(PLATFORM) });
  assert.equal(check(report, 'CIS-5.4.1').status, 'PASS');
  assert.equal(check(report, 'A812-2').status, 'PASS');
});

test('an existing volume on a writable path is kept; volume names never collide', () => {
  const pod = basePod();
  pod.spec.volumes.push({ name: 'a812-writable-0', emptyDir: {} }, { name: 'scratch', emptyDir: { medium: 'Memory' } });
  pod.spec.containers[0].volumeMounts.push({ name: 'scratch', mountPath: '/tmp' });
  const { manifest } = evaluate({ manifest: pod, rules: on(PLATFORM) });
  const mounts = manifest.spec.containers[0].volumeMounts.map((m) => [m.name, m.mountPath]);
  assert.deepEqual(mounts.slice(1), [['scratch', '/tmp'], ['a812-writable-1', '/home/workspace']]);
  assert.equal(manifest.spec.volumes.filter((v) => v.name === 'a812-writable-0').length, 1);
});

test('without parameters only /tmp is writable (engine default)', () => {
  const { report, manifest } = evaluate({ manifest: basePod(), rules: on() });
  assert.deepEqual(rule(report).parameters, { source: 'engine-default', writable: ['/tmp'] });
  assert.deepEqual(manifest.spec.containers[0].volumeMounts.slice(1), [{ name: 'a812-writable-0', mountPath: '/tmp' }]);
});

test('parameters may be given as an object', () => {
  const { manifest } = evaluate({ manifest: basePod(), rules: on({ writable: ['/data'] }) });
  assert.deepEqual(manifest.spec.containers[0].volumeMounts.slice(1), [{ name: 'a812-writable-0', mountPath: '/data' }]);
});

test('invalid parameters block instead of guessing (relative, system folder, "..", unknown key)', () => {
  for (const params of ['writable=tmp', 'writable=/usr/local', 'writable=/etc', 'writable=/home/../usr', 'readonly=/tmp', '/tmp']) {
    const { report, manifest } = evaluate({ manifest: basePod(), rules: on(params) });
    assert.equal(report.decision, 'DENY', params);
    assert.match(check(report, 'A812-1').reason, /Invalid parameters/, params);
    assert.ok(rule(report).parameters.errors.length > 0, params);
    assert.equal(manifest.spec.containers[0].securityContext, undefined, params);
  }
});

test('every container and init container is checked; Deployments use the Pod template', () => {
  const deployment = {
    apiVersion: 'apps/v1', kind: 'Deployment', metadata: { name: 'web' },
    spec: { template: { spec: {
      initContainers: [{ name: 'init', image: 'busybox' }],
      containers: [{ name: 'app', image: 'nginx' }],
    } } },
  };
  const { report, manifest } = evaluate({ manifest: deployment, rules: on('writable=/tmp') });
  const spec = manifest.spec.template.spec;
  assert.deepEqual(rule(report).checks.filter((c) => c.check === 'A812-1').map((c) => c.target),
    ['spec.initContainers[0].securityContext.readOnlyRootFilesystem', 'spec.containers[0].securityContext.readOnlyRootFilesystem']);
  assert.ok(spec.initContainers[0].securityContext.readOnlyRootFilesystem && spec.containers[0].securityContext.readOnlyRootFilesystem);
  assert.deepEqual(spec.volumes.map((v) => v.name), ['a812-writable-0', 'a812-writable-1'], 'one emptyDir per container and path');
});

test('ruleset lists A.8.12 with its three checks; six rules together on the baseline Pod (A.8.7 off)', () => {
  const rules = ['A.8.9', 'A.8.28', 'A.8.2', 'A.8.6'].map((id) => ({ id, enabled: true }))
    .concat([{ id: 'A.8.31', enabled: true, params: 'namespace=workstations, environment=development' }], on(PLATFORM));
  const { report, manifest } = evaluate({ manifest: basePod(), rules });
  const described = report.ruleset.find((r) => r.id === 'A.8.12');
  assert.deepEqual(described.checks.map((c) => [c.id, c.remediation]), [['A812-1', 'auto'], ['A812-2', 'block'], ['CIS-5.4.1', 'block']]);
  assert.equal(report.engine.ruleset_version, '0.7.0');
  assert.equal(report.decision, 'ALLOW');
  assert.equal(report.summary.checks_total, 20, 'A.8.7 is off here (no scan information) but its check is still evaluated');
  assert.equal(report.summary.passed, 12);
  assert.equal(report.summary.remediated, 7);
  assert.equal(report.summary.violations_not_enforced, 1);
  const sc = manifest.spec.containers[0].securityContext;
  assert.deepEqual([sc.allowPrivilegeEscalation, sc.readOnlyRootFilesystem, sc.capabilities.drop], [false, true, ['ALL']]);
  assert.equal(sha256(canonicalJson(manifest)), report.manifest.sha256_after);
});
