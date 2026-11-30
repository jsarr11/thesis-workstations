const test = require('node:test');
const assert = require('node:assert/strict');
const { evaluate } = require('../src/engine');

// Ίδιο σχήμα με το baseline manifest της πλατφόρμας των workstations (χωρίς securityContext)
const basePod = () => ({
  apiVersion: 'v1',
  kind: 'Pod',
  metadata: { name: 'workstation-test-0001', labels: { app: 'workstation-test-0001' } },
  spec: {
    containers: [{ name: 'workspace', image: 'workstation-profile:developer', ports: [{ containerPort: 3000 }] }],
    volumes: [{ name: 'workstation-token', secret: { secretName: 'workstation-test-0001-token' } }],
  },
});
const A82_ON = [{ id: 'A.8.2', enabled: true }];
const A82_OFF = [{ id: 'A.8.2', enabled: false, changed_by: 'admin@example.com', changed_at: '2026-11-30T10:00:00Z' }];
const ALL_ON = [{ id: 'A.8.9', enabled: true }, { id: 'A.8.28', enabled: true }, ...A82_ON];
const rule = (report) => report.rules.find((r) => r.rule === 'A.8.2');
const check = (report, id) => rule(report).checks.filter((c) => c.check === id);

test('baseline Pod: A.8.2 ON adds capabilities.drop ALL to the container and allows deploy', () => {
  const input = basePod();
  const { report, manifest } = evaluate({ manifest: input, rules: A82_ON });

  assert.equal(report.decision, 'ALLOW');
  assert.equal(rule(report).outcome, 'REMEDIATED');
  assert.deepEqual(manifest.spec.containers[0].securityContext, { capabilities: { drop: ['ALL'] } });
  const drop = check(report, 'CIS-5.2.10')[0];
  assert.equal(drop.status, 'REMEDIATED');
  assert.equal(drop.before, null);
  assert.deepEqual(drop.after, ['ALL']);
  assert.equal(drop.container, 'workspace');
  for (const id of ['CIS-5.2.2', 'CIS-5.2.8', 'CIS-5.2.9']) assert.equal(check(report, id)[0].status, 'PASS', id);
  assert.equal(input.spec.containers[0].securityContext, undefined, 'input manifest is not mutated');
});

test('baseline Pod: A.8.2 OFF leaves manifest unchanged and records the violation as not enforced', () => {
  const input = basePod();
  const { report, manifest } = evaluate({ manifest: input, rules: A82_OFF });

  assert.equal(report.decision, 'ALLOW');
  assert.equal(manifest.spec.containers[0].securityContext, undefined);
  assert.equal(rule(report).enabled, false);
  assert.equal(rule(report).outcome, 'DISABLED_VIOLATIONS_FOUND');
  assert.equal(rule(report).setting_changed_by, 'admin@example.com');
  assert.equal(check(report, 'CIS-5.2.10')[0].status, 'VIOLATION_NOT_ENFORCED');
});

test('all three rules ON on the baseline Pod: three remediations in one container securityContext, deploy allowed', () => {
  const { report, manifest } = evaluate({ manifest: basePod(), rules: ALL_ON });

  assert.equal(report.decision, 'ALLOW');
  assert.deepEqual(report.summary.rules_enabled, ['A.8.9', 'A.8.28', 'A.8.2']);
  assert.equal(report.summary.remediated, 3);
  assert.deepEqual(manifest.spec.containers[0].securityContext, { allowPrivilegeEscalation: false, capabilities: { drop: ['ALL'] } });
  assert.deepEqual(manifest.spec.securityContext, { runAsNonRoot: true });
});

test('existing securityContext and capabilities are preserved; other drops are replaced by ALL', () => {
  const pod = basePod();
  pod.spec.containers[0].securityContext = { readOnlyRootFilesystem: true, capabilities: { drop: ['NET_RAW'], add: ['NET_BIND_SERVICE'] } };
  const { report, manifest } = evaluate({ manifest: pod, rules: A82_ON });

  assert.equal(report.decision, 'ALLOW');
  assert.deepEqual(manifest.spec.containers[0].securityContext,
    { readOnlyRootFilesystem: true, capabilities: { drop: ['ALL'], add: ['NET_BIND_SERVICE'] } });
  assert.deepEqual(check(report, 'CIS-5.2.10')[0].before, ['NET_RAW']);
  assert.equal(check(report, 'CIS-5.2.9')[0].status, 'PASS', 'NET_BIND_SERVICE is allowed');
});

test('drop ALL already present is compliant; other spellings are corrected to exactly "ALL"', () => {
  for (const drop of [['ALL'], ['NET_RAW', 'ALL']]) {
    const pod = basePod();
    pod.spec.containers[0].securityContext = { capabilities: { drop } };
    const { report, manifest } = evaluate({ manifest: pod, rules: A82_ON });
    assert.equal(rule(report).outcome, 'COMPLIANT', JSON.stringify(drop));
    assert.deepEqual(manifest.spec.containers[0].securityContext.capabilities.drop, drop, 'unchanged');
  }
  for (const drop of [['all'], ['CAP_ALL']]) {
    const pod = basePod();
    pod.spec.containers[0].securityContext = { capabilities: { drop } };
    const { report, manifest } = evaluate({ manifest: pod, rules: A82_ON });
    assert.equal(check(report, 'CIS-5.2.10')[0].status, 'REMEDIATED', JSON.stringify(drop));
    assert.deepEqual(manifest.spec.containers[0].securityContext.capabilities.drop, ['ALL']);
  }
});

test('every container is checked, including init containers', () => {
  const pod = basePod();
  pod.spec.initContainers = [{ name: 'init', image: 'busybox', securityContext: { capabilities: { drop: ['ALL'] } } }];
  pod.spec.containers.push({ name: 'sidecar', image: 'busybox' });
  const { report, manifest } = evaluate({ manifest: pod, rules: A82_ON });

  const drops = check(report, 'CIS-5.2.10');
  assert.deepEqual(drops.map((c) => [c.target, c.status]), [
    ['spec.initContainers[0].securityContext.capabilities.drop', 'PASS'],
    ['spec.containers[0].securityContext.capabilities.drop', 'REMEDIATED'],
    ['spec.containers[1].securityContext.capabilities.drop', 'REMEDIATED'],
  ]);
  assert.deepEqual(manifest.spec.containers[1].securityContext.capabilities.drop, ['ALL']);
});

test('privileged: true blocks the deployment and is never changed silently', () => {
  const pod = basePod();
  pod.spec.containers[0].securityContext = { privileged: true };
  const { report, manifest } = evaluate({ manifest: pod, rules: A82_ON });

  assert.equal(report.decision, 'DENY');
  assert.equal(rule(report).outcome, 'BLOCKED');
  const priv = check(report, 'CIS-5.2.2')[0];
  assert.equal(priv.status, 'BLOCKED');
  assert.equal(priv.target, 'spec.containers[0].securityContext.privileged');
  assert.equal(priv.before, true);
  assert.match(priv.reason, /privileged/);
  assert.equal(manifest.spec.containers[0].securityContext.privileged, true);
});

test('NET_RAW in capabilities.add blocks under 5.2.8 (with or without the CAP_ prefix)', () => {
  for (const cap of ['NET_RAW', 'CAP_NET_RAW']) {
    const pod = basePod();
    pod.spec.containers[0].securityContext = { capabilities: { add: [cap] } };
    const { report } = evaluate({ manifest: pod, rules: A82_ON });
    assert.equal(report.decision, 'DENY', cap);
    assert.equal(check(report, 'CIS-5.2.8')[0].status, 'BLOCKED');
    assert.deepEqual(check(report, 'CIS-5.2.8')[0].before, [cap]);
    assert.equal(check(report, 'CIS-5.2.9')[0].status, 'PASS', 'NET_RAW is reported once, under 5.2.8');
  }
});

test('other added capabilities block under 5.2.9; ALL is reported under both 5.2.8 and 5.2.9', () => {
  const pod = basePod();
  pod.spec.containers[0].securityContext = { capabilities: { add: ['SYS_ADMIN', 'NET_BIND_SERVICE', 'net_admin'] } };
  const { report } = evaluate({ manifest: pod, rules: A82_ON });
  assert.equal(report.decision, 'DENY');
  assert.deepEqual(check(report, 'CIS-5.2.9')[0].before, ['SYS_ADMIN', 'net_admin']);
  assert.equal(check(report, 'CIS-5.2.8')[0].status, 'PASS');

  const all = basePod();
  all.spec.containers[0].securityContext = { capabilities: { add: ['ALL'] } };
  const second = evaluate({ manifest: all, rules: A82_ON });
  assert.equal(check(second.report, 'CIS-5.2.8')[0].status, 'BLOCKED');
  assert.equal(check(second.report, 'CIS-5.2.9')[0].status, 'BLOCKED');
});

test('privileged and added capabilities with the rule OFF are reported but do not block', () => {
  const pod = basePod();
  pod.spec.containers[0].securityContext = { privileged: true, capabilities: { add: ['SYS_ADMIN'] } };
  const { report } = evaluate({ manifest: pod, rules: A82_OFF });
  assert.equal(report.decision, 'ALLOW');
  for (const id of ['CIS-5.2.2', 'CIS-5.2.9', 'CIS-5.2.10']) assert.equal(check(report, id)[0].status, 'VIOLATION_NOT_ENFORCED', id);
});

test('works on Deployments (Pod template)', () => {
  const deployment = { apiVersion: 'apps/v1', kind: 'Deployment', metadata: { name: 'web' }, spec: { template: { spec: basePod().spec } } };
  const { manifest } = evaluate({ manifest: deployment, rules: A82_ON });
  assert.deepEqual(manifest.spec.template.spec.containers[0].securityContext.capabilities.drop, ['ALL']);
});

test('ruleset lists A.8.2 with its four checks', () => {
  const { report } = evaluate({ manifest: basePod(), rules: A82_ON });
  const described = report.ruleset.find((r) => r.id === 'A.8.2');
  assert.equal(described.iso.control, 'A.8.2');
  assert.deepEqual(described.checks.map((c) => [c.id, c.remediation]),
    [['CIS-5.2.10', 'auto'], ['CIS-5.2.2', 'block'], ['CIS-5.2.8', 'block'], ['CIS-5.2.9', 'block']]);
  assert.equal(report.engine.ruleset_version, '0.4.0');
});
