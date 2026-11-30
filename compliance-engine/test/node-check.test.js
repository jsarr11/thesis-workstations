const test = require('node:test');
const assert = require('node:assert/strict');
const { EventEmitter } = require('events');
const { PassThrough } = require('stream');
const { parseLines, recheck, totals, readNodeArgs, CHECKS } = require('../src/node-check');
const { createCluster, scannerRbacManifest } = require('../src/cluster');

// Γραμμές όπως τις γράφει το k3s στο journal (journalctl -o cat)
const APISERVER = 'time="2026-11-30T10:00:00Z" level=info msg="Running kube-apiserver --advertise-port=6443 --anonymous-auth=false '
  + '--authorization-mode=Node,RBAC --client-ca-file=/var/lib/rancher/k3s/server/tls/client-ca.crt --enable-admission-plugins=NodeRestriction '
  + '--etcd-cafile=/var/lib/rancher/k3s/server/tls/etcd/server-ca.crt --kubelet-certificate-authority=/var/lib/rancher/k3s/server/tls/server-ca.crt '
  + '--kubelet-client-certificate=/c.crt --kubelet-client-key=/c.key --service-account-key-file=/sa.pub '
  + '--tls-cert-file=/s.crt --tls-private-key-file=/s.key --profiling=false --tls-cipher-suites=TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"';
const CONTROLLER = 'time="x" level=info msg="Running kube-controller-manager --profiling=false --root-ca-file=/ca.crt '
  + '--service-account-private-key-file=/sa.key --use-service-account-credentials=true"';
const SCHEDULER = 'time="x" level=info msg="Running kube-scheduler --bind-address=127.0.0.1 --profiling=false"';
const KUBELET = 'time="x" level=info msg="Running kubelet --anonymous-auth=false --read-only-port=0"';
const LIBS = `failed to run: "journalctl -m -u k3s | grep 'Running kube-apiserver' | tail -n1 | grep 'anonymous-auth'", output: "${'Error loading shared library libacl.so.1\\n'.repeat(200)}", error: exit status 1`;
const journalFail = (id, status = 'FAIL') => ({ id, description: `check ${id}`, status, scored: true, remediation: 'k3s default', reason: LIBS });

test('parseLines: flags of the last start of each component, quotes removed', () => {
  const older = 'msg="Running kube-apiserver --anonymous-auth=true --profiling=true"';
  const c = parseLines([older, APISERVER, CONTROLLER, SCHEDULER, KUBELET, 'msg="something else"']);
  assert.equal(c['kube-apiserver']['anonymous-auth'], 'false', 'the latest line wins');
  assert.equal(c['kube-apiserver']['authorization-mode'], 'Node,RBAC');
  assert.equal(c['kube-apiserver']['tls-cipher-suites'], 'TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256');
  assert.equal(c['kube-scheduler']['bind-address'], '127.0.0.1');
  assert.equal(c.kubelet['read-only-port'], '0');
  assert.deepEqual(parseLines(['no k3s here']), {});
});

test('recheck: a check kube-bench could not run is measured on the node with the same criterion', () => {
  const components = parseLines([APISERVER, CONTROLLER, SCHEDULER, KUBELET]);
  const ids = Object.keys(CHECKS);
  const { results, rechecked } = recheck(ids.map((id) => journalFail(id)), components);
  assert.deepEqual(rechecked, ids);
  for (const r of results) {
    assert.equal(r.status, 'PASS', `${r.id} ${r.observed}`);
    assert.equal(r.kube_bench_status, 'FAIL');
    assert.equal(r.checked_by, 'compliance-engine on the node');
    assert.equal(r.reason, undefined, 'the misleading reason is replaced by the measurement');
    assert.equal(r.remediation, undefined, 'no remediation for a PASS');
  }
  assert.equal(results.find((r) => r.id === '1.2.1').observed, '--anonymous-auth=false');
  assert.equal(results.find((r) => r.id === '1.2.10').observed, '--enable-admission-plugins=NodeRestriction');
  assert.equal(results.find((r) => r.id === '1.2.4').observed, '--kubelet-client-certificate=/c.crt --kubelet-client-key=/c.key');
});

test('recheck: a check that fails silently in kube-bench (no reason) is also measured', () => {
  const silent = { id: '1.2.24', description: 'tls-cert-file', status: 'FAIL', scored: true, remediation: 'r' };
  const missingKey = parseLines(['msg="Running kube-apiserver --tls-cert-file=/s.crt"']);
  const [ok] = recheck([silent], parseLines([APISERVER])).results;
  assert.equal(ok.status, 'PASS');
  const [bad] = recheck([silent], missingKey).results;
  assert.equal(bad.status, 'FAIL', 'both the certificate and the key are required');
  assert.equal(bad.observed, '--tls-cert-file=/s.crt --tls-private-key-file not set');
  const [passed] = recheck([{ ...silent, status: 'PASS' }], missingKey).results;
  assert.equal(passed.checked_by, undefined, 'a PASS of kube-bench is not touched');
});

test('recheck: 1.2.26 is not applicable when k3s has no etcd (kine over a unix socket)', () => {
  const kine = parseLines(['msg="Running kube-apiserver --etcd-servers=unix://kine.sock --anonymous-auth=false"']);
  const [r] = recheck([journalFail('1.2.26')], kine).results;
  assert.equal(r.status, 'INFO');
  assert.equal(r.kube_bench_status, 'FAIL');
  assert.equal(r.observed, '--etcd-servers=unix://kine.sock');
  assert.match(r.expected, /not applicable/);
  const etcd = parseLines(['msg="Running kube-apiserver --etcd-servers=https://127.0.0.1:2379"']);
  assert.equal(recheck([journalFail('1.2.26')], etcd).results[0].status, 'FAIL', 'with etcd the CA is required');
});

test('recheck: a wrong or missing setting on the node is a real FAIL, with the observed value', () => {
  const components = parseLines(['msg="Running kube-apiserver --anonymous-auth=true --authorization-mode=AlwaysAllow --tls-cipher-suites=TLS_RSA_WITH_RC4_128_SHA"']);
  const { results } = recheck(['1.2.1', '1.2.6', '1.2.7', '1.2.15', '1.2.29'].map((id) => journalFail(id)), components);
  const by = Object.fromEntries(results.map((r) => [r.id, r]));
  assert.equal(by['1.2.1'].status, 'FAIL');
  assert.equal(by['1.2.1'].observed, '--anonymous-auth=true');
  assert.equal(by['1.2.1'].remediation, 'k3s default', 'remediation kept for a real FAIL');
  assert.equal(by['1.2.6'].status, 'FAIL');
  assert.equal(by['1.2.7'].status, 'FAIL');
  assert.equal(by['1.2.15'].status, 'FAIL');
  assert.equal(by['1.2.15'].observed, '--profiling not set');
  assert.equal(by['1.2.29'].status, 'FAIL');
});

test('recheck: other results stay as kube-bench reported them; long reasons are shortened', () => {
  const plainFail = { id: '1.1.9', status: 'FAIL', scored: true };
  const manual = { ...journalFail('1.2.9', 'WARN'), scored: false };
  const forbidden = { id: '5.1.1', status: 'FAIL', reason: 'failed to run: "kubectl get clusterrolebindings", output: "Forbidden"' };
  const noComponent = journalFail('4.2.4');
  const { results, rechecked } = recheck([plainFail, manual, forbidden, noComponent], parseLines([APISERVER]));
  assert.deepEqual(rechecked, []);
  assert.deepEqual(results[0], plainFail);
  assert.equal(results[1].status, 'WARN', 'a manual check is left to a human');
  assert.ok(results[1].reason.length < 320 && results[1].reason.endsWith('(shortened)'));
  assert.deepEqual(results[2], forbidden, 'not a journalctl failure');
  assert.equal(results[3].status, 'FAIL', 'kubelet line not found: not measured, left as is');
  assert.deepEqual(totals(results), { pass: 0, fail: 3, warn: 1, info: 0 });
});

test('scanner RBAC: its own service account, read-only verbs only', () => {
  const list = scannerRbacManifest('compliance-system');
  const [def, sa, role, binding] = list.items;
  assert.deepEqual([def.metadata.name, def.automountServiceAccountToken], ['default', false], 'CIS 5.1.5');
  assert.equal(sa.metadata.namespace, 'compliance-system');
  assert.equal(sa.automountServiceAccountToken, false, 'the token is mounted explicitly by the Job');
  const verbs = new Set(role.rules.flatMap((r) => r.verbs));
  assert.deepEqual([...verbs].sort(), ['get', 'list']);
  assert.ok(role.rules.some((r) => r.resources.includes('clusterrolebindings')));
  assert.deepEqual(binding.subjects, [{ kind: 'ServiceAccount', name: 'kube-bench', namespace: 'compliance-system' }]);
  assert.equal(binding.roleRef.name, role.metadata.name);
});

// Ψεύτικο kubectl που επιστρέφει έξοδο kube-bench με αποτυχίες του journalctl
const OUTPUT = JSON.stringify({
  Controls: [{
    version: 'k3s-cis-1.9', detected_version: 'k3s-cis-1.9', node_type: 'master',
    tests: [{ section: '1.2', desc: 'API Server', results: [
      { test_number: '1.2.1', test_desc: 'anonymous-auth', status: 'FAIL', scored: true, remediation: 'r', reason: LIBS },
      { test_number: '1.2.2', test_desc: 'token-auth-file', status: 'PASS', scored: true },
      { test_number: '1.2.9', test_desc: 'EventRateLimit', status: 'WARN', scored: false, reason: LIBS },
    ] }],
  }],
  Totals: { total_pass: 1, total_fail: 1, total_warn: 1, total_info: 0 },
});
function fakeExec() {
  return (command, args, options, cb) => {
    const [verb, kind] = args;
    setImmediate(() => {
      if (verb === 'get' && kind === 'job') return cb(null, JSON.stringify({ status: { succeeded: 1 } }), '');
      if (verb === 'logs') return cb(null, OUTPUT, '');
      if (verb === 'get' && kind === 'namespace') return cb(null, JSON.stringify({ metadata: { labels: { 'pod-security.kubernetes.io/enforce': 'baseline' } } }), '');
      return cb(null, 'ok', '');
    });
    return { stdin: { end() {} } };
  };
}
const CONFIG = { kubectl: 'kubectl', namespaces: ['workstations'], scanNamespace: 'compliance-system', kubeBenchImage: 'img', scanTimeoutSeconds: 5 };

test('scan: rechecks on the node, recomputes the totals and keeps those of kube-bench as evidence', async () => {
  const readNodeArgs = async () => ({ components: parseLines([APISERVER]) });
  const report = await createCluster(CONFIG, { exec: fakeExec(), readNodeArgs }).scan();
  assert.equal(report.status, 'COMPLETED');
  assert.deepEqual(report.summary, { pass: 2, fail: 0, warn: 1, info: 0, psa_compliant: true });
  assert.deepEqual(report.kube_bench.totals_reported_by_kube_bench, { pass: 1, fail: 1, warn: 1, info: 0 });
  const nc = report.kube_bench.node_check;
  assert.equal(nc.enabled, true);
  assert.equal(nc.journalctl_failed_in_kube_bench, 2);
  assert.equal(nc.candidates, 1, 'only 1.2.1 is in the table; 1.2.9 is manual');
  assert.deepEqual(nc.rechecked, ['1.2.1']);
  assert.deepEqual(nc.components_found, ['kube-apiserver']);
  const r121 = report.kube_bench.results.find((r) => r.id === '1.2.1');
  assert.equal(r121.status, 'PASS');
  assert.equal(r121.kube_bench_status, 'FAIL');
  assert.ok(JSON.stringify(report).length < 5000, 'the repeated library errors are no longer stored in full');
});

test('scan: if the node log cannot be read, kube-bench results stay and the reason is recorded', async () => {
  const readNodeArgs = async () => ({ components: {}, error: 'journalctl could not run: spawn journalctl ENOENT' });
  const report = await createCluster(CONFIG, { exec: fakeExec(), readNodeArgs }).scan();
  assert.equal(report.status, 'COMPLETED');
  assert.deepEqual(report.summary, { pass: 1, fail: 1, warn: 1, info: 0, psa_compliant: true });
  assert.match(report.kube_bench.node_check.error, /ENOENT/);
  assert.deepEqual(report.kube_bench.node_check.rechecked, []);
});

test('scan: node check can be switched off (CLUSTER_NODE_CHECK=false)', async () => {
  let called = false;
  const readNodeArgs = async () => { called = true; return { components: {} }; };
  const report = await createCluster({ ...CONFIG, nodeCheck: false }, { exec: fakeExec(), readNodeArgs }).scan();
  assert.equal(called, false);
  assert.equal(report.kube_bench.node_check.enabled, false);
  assert.equal(report.summary.fail, 1);
});

// Ψεύτικο spawn: ένα παιδί με stdout που στέλνει γραμμές και κλείνει
function fakeSpawn(lines, code = 0) {
  return (command, args) => {
    const child = new EventEmitter();
    child.stdout = new PassThrough();
    child.kill = () => {};
    child.args = args;
    setImmediate(() => {
      child.stdout.end(lines.join('\n'));
      child.stdout.on('end', () => setImmediate(() => child.emit('close', code)));
    });
    return child;
  };
}

test('readNodeArgs: fixed journalctl arguments, streamed line by line', async () => {
  let seen;
  const spawnFn = (cmd, args, opts) => { seen = { cmd, args }; return fakeSpawn([APISERVER, 'noise', KUBELET])(cmd, args, opts); };
  const res = await readNodeArgs({ spawnFn });
  assert.equal(seen.cmd, 'journalctl');
  assert.deepEqual(seen.args, ['-b', '-u', 'k3s', '-u', 'k3s-agent', '--no-pager', '-o', 'cat']);
  assert.equal(res.error, undefined);
  assert.equal(res.components['kube-apiserver']['anonymous-auth'], 'false');
  assert.equal(res.components.kubelet['read-only-port'], '0');
});

test('readNodeArgs: a missing journalctl or a non-zero exit is reported, not thrown', async () => {
  const missing = await readNodeArgs({ command: 'journalctl-that-does-not-exist-a827' });
  assert.match(missing.error, /could not run/);
  assert.deepEqual(missing.components, {});
  const failed = await readNodeArgs({ spawnFn: fakeSpawn([], 1) });
  assert.match(failed.error, /exited with code 1/);
});
