const test = require('node:test');
const assert = require('node:assert/strict');
const { evaluate } = require('../src/engine');

// Ίδιο σχήμα με το baseline manifest της πλατφόρμας των workstations (χωρίς namespace, χωρίς label περιβάλλοντος)
const basePod = () => ({
  apiVersion: 'v1',
  kind: 'Pod',
  metadata: { name: 'workstation-test-0001', labels: { app: 'workstation-test-0001', 'managed-by': 'thesis-manager' } },
  spec: {
    containers: [{ name: 'workspace', image: 'workstation-profile:developer', ports: [{ containerPort: 3000 }] }],
  },
});
const PLATFORM = 'namespace=workstations, environment=development';
const on = (params) => [{ id: 'A.8.31', enabled: true, ...(params !== undefined ? { params } : {}) }];
const OFF = [{ id: 'A.8.31', enabled: false, changed_by: 'admin@example.com', changed_at: '2026-11-30T12:00:00Z', params: PLATFORM }];
const rule = (report) => report.rules.find((r) => r.rule === 'A.8.31');
const check = (report, id) => rule(report).checks.find((c) => c.check === id);

test('baseline Pod: A.8.31 ON places the Pod in the namespace of the profile and labels its environment', () => {
  const input = basePod();
  const { report, manifest } = evaluate({ manifest: input, rules: on(PLATFORM) });
  assert.equal(report.decision, 'ALLOW');
  assert.equal(rule(report).outcome, 'REMEDIATED');
  assert.equal(manifest.metadata.namespace, 'workstations');
  assert.deepEqual(manifest.metadata.labels, { app: 'workstation-test-0001', 'managed-by': 'thesis-manager', environment: 'development' });
  const ns = check(report, 'A831-1');
  assert.deepEqual([ns.status, ns.target, ns.before, ns.after], ['REMEDIATED', 'metadata.namespace', null, 'workstations']);
  const env = check(report, 'A831-2');
  assert.deepEqual([env.status, env.target, env.before, env.after], ['REMEDIATED', 'metadata.labels.environment', null, 'development']);
  assert.deepEqual(rule(report).parameters, { source: 'platform', namespace: 'workstations', environment: 'development' });
  assert.equal(input.metadata.namespace, undefined, 'input manifest is not mutated');
  assert.equal(input.metadata.labels.environment, undefined);
});

test('baseline Pod: A.8.31 OFF leaves the manifest unchanged and records both violations as not enforced', () => {
  const input = basePod();
  const { report, manifest } = evaluate({ manifest: input, rules: OFF });
  assert.equal(report.decision, 'ALLOW');
  assert.deepEqual(manifest, input);
  assert.equal(report.manifest.sha256_before, report.manifest.sha256_after, 'nothing is added, not even empty objects');
  assert.equal(rule(report).outcome, 'DISABLED_VIOLATIONS_FOUND');
  assert.equal(rule(report).setting_changed_by, 'admin@example.com');
  assert.equal(check(report, 'A831-1').status, 'VIOLATION_NOT_ENFORCED');
  assert.equal(check(report, 'A831-2').status, 'VIOLATION_NOT_ENFORCED');
});

test('a Pod already in its namespace and with its label is compliant', () => {
  const pod = basePod();
  pod.metadata.namespace = 'workstations';
  pod.metadata.labels.environment = 'development';
  const { report, manifest } = evaluate({ manifest: pod, rules: on(PLATFORM) });
  assert.equal(rule(report).outcome, 'COMPLIANT');
  assert.deepEqual(manifest, pod);
});

test('the default namespace and system namespaces are blocked (CIS 5.7.4)', () => {
  for (const ns of ['default', 'kube-system', 'kube-public', 'kube-node-lease']) {
    const pod = basePod();
    pod.metadata.namespace = ns;
    const { report, manifest } = evaluate({ manifest: pod, rules: on(PLATFORM) });
    assert.equal(report.decision, 'DENY', ns);
    assert.equal(check(report, 'A831-1').status, 'BLOCKED');
    assert.match(check(report, 'A831-1').reason, /not a dedicated namespace/);
    assert.equal(manifest.metadata.namespace, ns, 'an explicit namespace is never changed silently');
  }
});

test('a namespace other than that of the profile is blocked', () => {
  const pod = basePod();
  pod.metadata.namespace = 'production';
  const { report } = evaluate({ manifest: pod, rules: on(PLATFORM) });
  assert.equal(report.decision, 'DENY');
  assert.match(check(report, 'A831-1').reason, /not the namespace of this environment \("workstations"\)/);
});

test('a different environment label is blocked; a namespace is accepted when the platform sets none', () => {
  const pod = basePod();
  pod.metadata.namespace = 'team-a';
  pod.metadata.labels.environment = 'production';
  const { report } = evaluate({ manifest: pod, rules: on('environment=development') });
  assert.equal(check(report, 'A831-1').status, 'PASS', 'any dedicated namespace is accepted without a configured one');
  assert.equal(check(report, 'A831-2').status, 'BLOCKED');
  assert.match(check(report, 'A831-2').reason, /does not match the environment of this profile/);
});

test('without parameters: missing namespace is blocked, the label gets the default environment', () => {
  const { report, manifest } = evaluate({ manifest: basePod(), rules: on() });
  assert.equal(report.decision, 'DENY');
  assert.match(check(report, 'A831-1').reason, /no namespace configured/);
  assert.equal(check(report, 'A831-2').status, 'REMEDIATED');
  assert.equal(manifest.metadata.labels.environment, 'development');
  assert.equal(rule(report).parameters.source, 'engine-default');
});

test('parameters may be given as an object', () => {
  const { manifest } = evaluate({ manifest: basePod(), rules: on({ namespace: 'labs', environment: 'test' }) });
  assert.equal(manifest.metadata.namespace, 'labs');
  assert.equal(manifest.metadata.labels.environment, 'test');
});

test('invalid parameters block instead of guessing', () => {
  for (const params of ['namespace=Bad_Name', 'namespace=default', 'environment=-x', 'zone=eu']) {
    const { report, manifest } = evaluate({ manifest: basePod(), rules: on(params) });
    assert.equal(report.decision, 'DENY', params);
    assert.match(check(report, 'A831-1').reason, /Invalid parameters/, params);
    assert.ok(rule(report).parameters.errors.length > 0);
    assert.equal(manifest.metadata.namespace, undefined);
  }
});

test('Deployments: namespace on the object, label on the Pod template', () => {
  const deployment = {
    apiVersion: 'apps/v1', kind: 'Deployment', metadata: { name: 'web' },
    spec: { template: { spec: basePod().spec } },
  };
  const { report, manifest } = evaluate({ manifest: deployment, rules: on(PLATFORM) });
  assert.equal(manifest.metadata.namespace, 'workstations');
  assert.deepEqual(manifest.spec.template.metadata, { labels: { environment: 'development' } });
  assert.equal(check(report, 'A831-2').target, 'spec.template.metadata.labels.environment');
});

test('ruleset lists A.8.31 with its two checks; all five rules together on the baseline Pod', () => {
  const rules = ['A.8.9', 'A.8.28', 'A.8.2'].map((id) => ({ id, enabled: true }))
    .concat([{ id: 'A.8.6', enabled: true }], on(PLATFORM));
  const { report, manifest } = evaluate({ manifest: basePod(), rules });
  const described = report.ruleset.find((r) => r.id === 'A.8.31');
  assert.deepEqual(described.checks.map((c) => [c.id, c.remediation]), [['A831-1', 'auto'], ['A831-2', 'auto']]);
  assert.equal(report.engine.ruleset_version, '0.7.0');
  assert.equal(report.decision, 'ALLOW');
  assert.equal(report.summary.checks_total, 20, 'A.8.12 and A.8.7 are off here but their checks are still evaluated');
  assert.equal(report.summary.passed, 12);
  assert.equal(report.summary.remediated, 6);
  assert.equal(manifest.metadata.namespace, 'workstations');
});
