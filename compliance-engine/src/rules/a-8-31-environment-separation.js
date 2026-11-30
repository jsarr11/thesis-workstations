// ISO/IEC 27001:2022 A.8.31 Separation of development, test and production environments
// Κάθε workload σε δικό του namespace, ποτέ στο default ή σε namespace του συστήματος (CIS Kubernetes v1.8 §5.7.4,
// §5.7.1), και με label που δηλώνει το περιβάλλον του, ώστε policies (NetworkPolicy, quotas) και έλεγχοι να ξεχωρίζουν
// ανάπτυξη, δοκιμές και παραγωγή. Το namespace και το περιβάλλον έρχονται από την πλατφόρμα ανά profile (params).
const { getPodMetadata } = require('../workload');

const FORBIDDEN = ['default', 'kube-system', 'kube-public', 'kube-node-lease'];
const LABEL = 'environment';
const DEFAULTS = { namespace: null, environment: 'development' };
const DNS_LABEL = /^[a-z0-9]([-a-z0-9]*[a-z0-9])?$/;          // όνομα namespace (RFC 1123, έως 63 χαρακτήρες)
const LABEL_VALUE = /^[A-Za-z0-9]([-A-Za-z0-9_.]*[A-Za-z0-9])?$/; // τιμή label (έως 63 χαρακτήρες)

// params: { namespace, environment } ή κείμενο "namespace=workstations, environment=development".
// Χωρίς namespace ο κανόνας δεν ξέρει πού ανήκει το workload: ένα manifest χωρίς namespace μπλοκάρεται.
function params(raw) {
  const values = { ...DEFAULTS };
  const errors = [];
  const given = {};
  if (typeof raw === 'string' && raw.trim()) {
    for (const part of raw.split(/[,;]/).map((s) => s.trim()).filter(Boolean)) {
      const kv = part.match(/^(namespace|environment)\s*=\s*(\S+)$/);
      if (!kv) { errors.push(`Unrecognised parameter "${part}"`); continue; }
      given[kv[1]] = kv[2];
    }
  } else if (raw && typeof raw === 'object') {
    for (const key of ['namespace', 'environment']) if (raw[key] !== undefined) given[key] = String(raw[key]);
  }
  if (given.namespace !== undefined) {
    if (!DNS_LABEL.test(given.namespace) || given.namespace.length > 63) errors.push(`Invalid namespace "${given.namespace}"`);
    else if (FORBIDDEN.includes(given.namespace)) errors.push(`Namespace "${given.namespace}" is not a dedicated namespace`);
    else values.namespace = given.namespace;
  }
  if (given.environment !== undefined) {
    if (!LABEL_VALUE.test(given.environment) || given.environment.length > 63) errors.push(`Invalid environment "${given.environment}"`);
    else values.environment = given.environment;
  }
  const source = Object.keys(given).length ? 'platform' : 'engine-default';
  return { values, source, errors };
}

const invalid = (p) => (p.errors.length ? `Invalid parameters for this rule: ${p.errors.join('; ')}` : null);

module.exports = {
  id: 'A.8.31',
  title: 'Separation of development, test and production environments',
  iso: { standard: 'ISO/IEC 27001:2022', control: 'A.8.31', name: 'Separation of development, test and production environments' },
  source: 'CIS Kubernetes Benchmark v1.8, §5.7.1 and §5.7.4 (namespaces as administrative boundaries; the default namespace should not be used)',
  description: 'Development, testing and production environments shall be separated and secured.',
  params,
  checks: [
    {
      id: 'A831-1',
      title: 'Workloads must run in their dedicated namespace, never in default or a system namespace',
      remediation: 'auto',
      // Λείπει → μπαίνει το namespace του profile. Ρητό namespace (λάθος ή του συστήματος) δεν αλλάζει σιωπηλά: block.
      evaluate(spec, p = params(), manifest = {}) {
        const ns = manifest.metadata && manifest.metadata.namespace;
        const actual = ns === undefined ? null : ns;
        const expected = p.values.namespace;
        const finding = { target: 'metadata.namespace', actual, expected, compliant: false };
        if (invalid(p)) finding.reason = invalid(p);
        else if (actual !== null && FORBIDDEN.includes(actual)) finding.reason = `Namespace "${actual}" is not a dedicated namespace (CIS 5.7.4)`;
        else if (actual !== null && expected !== null && actual !== expected) finding.reason = `Namespace "${actual}" is not the namespace of this environment ("${expected}")`;
        else if (actual !== null) finding.compliant = true;
        else if (expected === null) finding.reason = 'No namespace in the manifest and no namespace configured for this rule';
        else finding.fix = () => { manifest.metadata = { ...manifest.metadata, namespace: expected }; return expected; };
        return [finding];
      },
    },

    {
      id: 'A831-2',
      title: `Pods must carry the label "${LABEL}" of their environment`,
      remediation: 'auto',
      // Το label στο Pod (ή στο Pod template), εκεί που το διαβάζουν NetworkPolicies και quotas.
      evaluate(spec, p = params(), manifest = {}) {
        const { holder, metadata, path } = getPodMetadata(manifest);
        const labels = metadata.labels || {};
        const actual = labels[LABEL] === undefined ? null : labels[LABEL];
        const expected = p.values.environment;
        const finding = { target: `${path}.labels.${LABEL}`, actual, expected, compliant: actual === expected };
        if (finding.compliant) return [finding];
        if (invalid(p)) finding.reason = invalid(p);
        else if (actual !== null) finding.reason = `Label ${LABEL}="${actual}" does not match the environment of this profile ("${expected}")`;
        else finding.fix = () => { holder.metadata = { ...metadata, labels: { ...metadata.labels, [LABEL]: expected } }; return expected; };
        return [finding];
      },
    },
  ],
};
