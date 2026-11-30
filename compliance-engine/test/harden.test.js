const test = require('node:test');
const assert = require('node:assert/strict');
const { hardenDefaultServiceAccounts, createKubectl } = require('../src/harden');

const sa = (namespace, automount) => ({ metadata: { name: 'default', namespace }, ...(automount === undefined ? {} : { automountServiceAccountToken: automount }) });

function fakeKubectl(items) {
  const calls = [];
  const kubectl = async (args) => {
    calls.push(args);
    if (args[0] === 'get') return JSON.stringify({ items });
    if (args[0] === 'patch') return 'patched';
    throw new Error(`unexpected ${args.join(' ')}`);
  };
  return { kubectl, calls };
}

test('harden: default service accounts without a false setting are patched, kube-system is exempt', async () => {
  const fake = fakeKubectl([sa('default'), sa('kube-system'), sa('workstations', true), sa('compliance-system', false), sa('kube-public')]);
  const r = await hardenDefaultServiceAccounts(fake.kubectl);
  assert.deepEqual(r, { patched: ['default', 'workstations', 'kube-public'], already: ['compliance-system'], exempt: ['kube-system'] });
  const get = fake.calls[0];
  assert.deepEqual(get.slice(0, 5), ['get', 'serviceaccounts', '--all-namespaces', '--field-selector', 'metadata.name=default']);
  const patches = fake.calls.filter((c) => c[0] === 'patch');
  assert.equal(patches.length, 3);
  for (const p of patches) {
    assert.deepEqual(p.slice(0, 3), ['patch', 'serviceaccount', 'default'], 'only the default account is touched');
    assert.deepEqual(JSON.parse(p[p.length - 1]), { automountServiceAccountToken: false });
  }
});

test('harden: nothing to do when every account is already set (idempotent)', async () => {
  const fake = fakeKubectl([sa('default', false), sa('kube-system'), sa('workstations', false)]);
  const r = await hardenDefaultServiceAccounts(fake.kubectl);
  assert.deepEqual(r.patched, []);
  assert.equal(fake.calls.filter((c) => c[0] === 'patch').length, 0);
});

test('harden: kubectl errors are reported with the command', async () => {
  const exec = (cmd, args, opts, cb) => setImmediate(() => cb(new Error('exit 1'), '', 'Forbidden'));
  const kubectl = createKubectl({ kubectl: 'kubectl', kubeconfig: '/k' }, exec);
  await assert.rejects(hardenDefaultServiceAccounts(kubectl), /kubectl get failed: Forbidden/);
});
