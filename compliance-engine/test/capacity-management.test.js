const test = require('node:test');
const assert = require('node:assert/strict');
const { evaluate } = require('../src/engine');
const { parseQuantity } = require('../src/rules/a-8-6-capacity-management');

// Ίδιο σχήμα με το baseline manifest της πλατφόρμας των workstations (χωρίς resources)
const basePod = () => ({
  apiVersion: 'v1',
  kind: 'Pod',
  metadata: { name: 'workstation-test-0001', labels: { app: 'workstation-test-0001' } },
  spec: {
    containers: [{ name: 'workspace', image: 'workstation-profile:developer', ports: [{ containerPort: 3000 }] }],
    volumes: [{ name: 'workstation-token', secret: { secretName: 'workstation-test-0001-token' } }],
  },
});
const ANALYST = 'requests.cpu=500m, requests.memory=1Gi, limits.cpu=2, limits.memory=4Gi';
const on = (params) => [{ id: 'A.8.6', enabled: true, ...(params !== undefined ? { params } : {}) }];
const A86_OFF = [{ id: 'A.8.6', enabled: false, changed_by: 'admin@example.com', changed_at: '2026-11-30T12:00:00Z', params: ANALYST }];
const rule = (report) => report.rules.find((r) => r.rule === 'A.8.6');
const check = (report, id) => rule(report).checks.filter((c) => c.check === id);

test('baseline Pod: A.8.6 ON with profile values adds requests and limits and allows deploy', () => {
  const input = basePod();
  const { report, manifest } = evaluate({ manifest: input, rules: on(ANALYST) });

  assert.equal(report.decision, 'ALLOW');
  assert.equal(rule(report).outcome, 'REMEDIATED');
  assert.deepEqual(manifest.spec.containers[0].resources,
    { requests: { cpu: '500m', memory: '1Gi' }, limits: { cpu: '2', memory: '4Gi' } });
  const c = check(report, 'A86-1')[0];
  assert.equal(c.status, 'REMEDIATED');
  assert.equal(c.before, null);
  assert.deepEqual(c.after, { requests: { cpu: '500m', memory: '1Gi' }, limits: { cpu: '2', memory: '4Gi' } });
  assert.equal(check(report, 'A86-2')[0].status, 'PASS');
  assert.deepEqual(rule(report).parameters,
    { source: 'platform', requests: { cpu: '500m', memory: '1Gi' }, limits: { cpu: '2', memory: '4Gi' } });
  assert.equal(input.spec.containers[0].resources, undefined, 'input manifest is not mutated');
});

test('without parameters the engine defaults are used and recorded as such', () => {
  const { report, manifest } = evaluate({ manifest: basePod(), rules: on() });
  assert.deepEqual(manifest.spec.containers[0].resources,
    { requests: { cpu: '250m', memory: '512Mi' }, limits: { cpu: '1', memory: '1Gi' } });
  assert.equal(rule(report).parameters.source, 'engine-default');
});

test('parameters may be given as an object and partially; the rest comes from the defaults', () => {
  const { manifest, report } = evaluate({ manifest: basePod(), rules: on({ limits: { memory: '2Gi' } }) });
  assert.deepEqual(manifest.spec.containers[0].resources,
    { requests: { cpu: '250m', memory: '512Mi' }, limits: { cpu: '1', memory: '2Gi' } });
  assert.equal(rule(report).parameters.source, 'platform');
});

test('baseline Pod: A.8.6 OFF leaves manifest unchanged and records the violation as not enforced', () => {
  const input = basePod();
  const { report, manifest } = evaluate({ manifest: input, rules: A86_OFF });
  assert.equal(report.decision, 'ALLOW');
  assert.equal(manifest.spec.containers[0].resources, undefined);
  assert.equal(rule(report).outcome, 'DISABLED_VIOLATIONS_FOUND');
  assert.equal(rule(report).setting_changed_by, 'admin@example.com');
  assert.equal(check(report, 'A86-1')[0].status, 'VIOLATION_NOT_ENFORCED');
  assert.equal(rule(report).parameters.limits.memory, '4Gi', 'the values that would apply are still recorded');
});

test('existing values are kept and only the missing ones are added', () => {
  const pod = basePod();
  pod.spec.containers[0].resources = { limits: { memory: '3Gi' } };
  const { report, manifest } = evaluate({ manifest: pod, rules: on(ANALYST) });
  assert.deepEqual(manifest.spec.containers[0].resources,
    { limits: { memory: '3Gi', cpu: '2' }, requests: { cpu: '500m', memory: '1Gi' } });
  assert.deepEqual(check(report, 'A86-1')[0].before, { limits: { memory: '3Gi' } });
});

test('a container with all four values is compliant; every container and init container is checked', () => {
  const full = { requests: { cpu: '100m', memory: '128Mi' }, limits: { cpu: '200m', memory: '256Mi' } };
  const pod = basePod();
  pod.spec.containers[0].resources = full;
  pod.spec.initContainers = [{ name: 'init', image: 'busybox' }];
  const { report, manifest } = evaluate({ manifest: pod, rules: on() });
  assert.deepEqual(check(report, 'A86-1').map((c) => [c.target, c.status]), [
    ['spec.initContainers[0].resources', 'REMEDIATED'],
    ['spec.containers[0].resources', 'PASS'],
  ]);
  assert.deepEqual(manifest.spec.containers[0].resources, full);
});

test('requests greater than limits block the deployment with a reason', () => {
  const pod = basePod();
  pod.spec.containers[0].resources = { requests: { cpu: '2', memory: '512Mi' }, limits: { cpu: '500m', memory: '1Gi' } };
  const { report } = evaluate({ manifest: pod, rules: on() });
  assert.equal(report.decision, 'DENY');
  const blocked = check(report, 'A86-2');
  assert.equal(blocked.length, 1);
  assert.equal(blocked[0].target, 'spec.containers[0].resources.requests.cpu');
  assert.match(blocked[0].reason, /greater than limits\.cpu/);
});

test('invalid quantities in the manifest block the deployment', () => {
  const pod = basePod();
  pod.spec.containers[0].resources = { requests: { cpu: 'lots', memory: '512Mi' }, limits: { cpu: '1', memory: '1Gi' } };
  const { report } = evaluate({ manifest: pod, rules: on() });
  assert.equal(report.decision, 'DENY');
  assert.match(check(report, 'A86-2')[0].reason, /not a valid Kubernetes quantity/);
});

test('invalid platform parameters block instead of guessing values', () => {
  for (const params of ['limits.memory=a-lot', 'cpu=1', 'requests.memory=8Gi, limits.memory=1Gi']) {
    const { report, manifest } = evaluate({ manifest: basePod(), rules: on(params) });
    assert.equal(report.decision, 'DENY', params);
    assert.equal(check(report, 'A86-1')[0].status, 'BLOCKED');
    assert.match(check(report, 'A86-1')[0].reason, /Invalid resource parameters/);
    assert.ok(rule(report).parameters.errors.length > 0);
    assert.equal(manifest.spec.containers[0].resources, undefined);
  }
});

test('quantities are parsed like Kubernetes does', () => {
  assert.equal(parseQuantity('250m'), 0.25);
  assert.equal(parseQuantity('2'), 2);
  assert.equal(parseQuantity('1Gi'), 2 ** 30);
  assert.equal(parseQuantity('1G'), 1e9);
  assert.equal(parseQuantity('512Mi') < parseQuantity('1Gi'), true);
  assert.equal(parseQuantity('-1'), null);
  assert.equal(parseQuantity('1 Gi'), null);
});

test('works on Deployments (Pod template)', () => {
  const deployment = { apiVersion: 'apps/v1', kind: 'Deployment', metadata: { name: 'web' }, spec: { template: { spec: basePod().spec } } };
  const { manifest } = evaluate({ manifest: deployment, rules: on(ANALYST) });
  assert.equal(manifest.spec.template.spec.containers[0].resources.limits.memory, '4Gi');
});

test('ruleset lists A.8.6 with its two checks; all four rules together on the baseline Pod', () => {
  const rules = [{ id: 'A.8.9', enabled: true }, { id: 'A.8.28', enabled: true }, { id: 'A.8.2', enabled: true }, ...on()];
  const { report, manifest } = evaluate({ manifest: basePod(), rules });
  const described = report.ruleset.find((r) => r.id === 'A.8.6');
  assert.deepEqual(described.checks.map((c) => [c.id, c.remediation]), [['A86-1', 'auto'], ['A86-2', 'block']]);
  assert.equal(report.engine.ruleset_version, '0.7.0');
  assert.equal(report.decision, 'ALLOW');
  assert.equal(report.summary.remediated, 4);
  assert.equal(report.summary.checks_total, 20, 'A.8.31, A.8.12 and A.8.7 are off here but their checks are still evaluated');
  assert.deepEqual(Object.keys(manifest.spec.containers[0]).filter((k) => ['securityContext', 'resources'].includes(k)), ['securityContext', 'resources']);
});
