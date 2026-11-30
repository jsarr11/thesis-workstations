// ISO/IEC 27001:2022 A.8.6 Capacity management
// Κάθε container δηλώνει requests και limits για CPU και μνήμη (Kubernetes resource management, NSA/CISA Kubernetes
// Hardening Guide). Χωρίς limits ένα workload μπορεί να καταναλώσει όλους τους πόρους του κόμβου και να ρίξει τα
// υπόλοιπα· χωρίς requests ο scheduler δεν ξέρει πόσους πόρους χρειάζεται.
// Οι τιμές έρχονται από την πλατφόρμα ανά profile (params του κανόνα), αλλιώς ισχύουν οι προεπιλογές του εργαλείου.
const { allContainers } = require('../workload');

const DEFAULTS = { requests: { cpu: '250m', memory: '512Mi' }, limits: { cpu: '1', memory: '1Gi' } };
const FIELDS = [['requests', 'cpu'], ['requests', 'memory'], ['limits', 'cpu'], ['limits', 'memory']];

// Kubernetes quantity → αριθμός (CPU σε cores, μνήμη σε bytes). null αν δεν είναι έγκυρη ποσότητα.
const SUFFIX = {
  '': 1, m: 1e-3, k: 1e3, M: 1e6, G: 1e9, T: 1e12, P: 1e15, E: 1e18,
  Ki: 2 ** 10, Mi: 2 ** 20, Gi: 2 ** 30, Ti: 2 ** 40, Pi: 2 ** 50, Ei: 2 ** 60,
};
function parseQuantity(q) {
  const m = String(q).trim().match(/^(\d+(?:\.\d+)?)(m|k|M|G|T|P|E|Ki|Mi|Gi|Ti|Pi|Ei)?$/);
  return m ? Number(m[1]) * SUFFIX[m[2] || ''] : null;
}

// params: αντικείμενο { requests: {cpu, memory}, limits: {cpu, memory} } ή κείμενο
// "requests.cpu=250m, requests.memory=512Mi, limits.cpu=1, limits.memory=1Gi" (π.χ. από τη στήλη τιμής του checklist).
// Ό,τι λείπει παίρνει την προεπιλογή· άκυρη τιμή καταγράφεται ως σφάλμα και ο κανόνας μπλοκάρει.
function params(raw) {
  const values = { requests: { ...DEFAULTS.requests }, limits: { ...DEFAULTS.limits } };
  const errors = [];
  const given = {};
  if (typeof raw === 'string' && raw.trim()) {
    for (const part of raw.split(/[,;]/).map((s) => s.trim()).filter(Boolean)) {
      const kv = part.match(/^(requests|limits)\.(cpu|memory)\s*=\s*(\S+)$/);
      if (!kv) { errors.push(`Unrecognised parameter "${part}"`); continue; }
      given[`${kv[1]}.${kv[2]}`] = kv[3];
    }
  } else if (raw && typeof raw === 'object') {
    for (const [group, key] of FIELDS) {
      if (raw[group] && raw[group][key] !== undefined) given[`${group}.${key}`] = String(raw[group][key]);
    }
  }
  for (const [path, value] of Object.entries(given)) {
    const [group, key] = path.split('.');
    if (parseQuantity(value) === null) errors.push(`Invalid quantity for ${path}: "${value}"`);
    else values[group][key] = value;
  }
  for (const key of ['cpu', 'memory']) {
    if (parseQuantity(values.requests[key]) > parseQuantity(values.limits[key])) {
      errors.push(`requests.${key} (${values.requests[key]}) is greater than limits.${key} (${values.limits[key]})`);
    }
  }
  const source = Object.keys(given).length ? 'platform' : 'engine-default';
  return { values, source, errors };
}

module.exports = {
  id: 'A.8.6',
  title: 'Capacity management',
  iso: { standard: 'ISO/IEC 27001:2022', control: 'A.8.6', name: 'Capacity management' },
  source: 'Kubernetes resource requests and limits (Kubernetes documentation; NSA/CISA Kubernetes Hardening Guide)',
  description: 'The use of resources shall be monitored and adjusted in line with current and expected capacity requirements.',
  params,
  checks: [
    {
      id: 'A86-1',
      title: 'Containers must declare CPU and memory requests and limits',
      remediation: 'auto',
      // Όσα λείπουν συμπληρώνονται με τις τιμές του profile· όσα υπάρχουν μένουν όπως είναι.
      evaluate(spec, p = params()) {
        return allContainers(spec).map(({ container, path }) => {
          const res = container.resources || {};
          const missing = FIELDS.filter(([g, k]) => !(res[g] && res[g][k] !== undefined));
          const actual = missing.length === FIELDS.length ? null
            : Object.fromEntries(['requests', 'limits'].filter((g) => res[g]).map((g) => [g, res[g]]));
          const finding = {
            target: `${path}.resources`,
            container: container.name,
            actual,
            expected: p.values,
            compliant: missing.length === 0,
          };
          if (p.errors.length) {
            // Οι τιμές της πλατφόρμας είναι άκυρες: καμία διόρθωση με τιμές που δεν ξέρουμε, το deployment μπλοκάρεται.
            finding.reason = `Invalid resource parameters for this rule: ${p.errors.join('; ')}`;
          } else {
            finding.fix = () => {
              const r = { ...container.resources };
              for (const [g, k] of missing) r[g] = { ...r[g], [k]: p.values[g][k] };
              container.resources = r;
              return { requests: r.requests, limits: r.limits };
            };
          }
          return finding;
        });
      },
    },

    {
      id: 'A86-2',
      title: 'Requests must be valid quantities and must not exceed limits',
      remediation: 'block',
      // Το Kubernetes απορρίπτει το Pod σε τέτοια περίπτωση· εδώ μπλοκάρεται πριν από το deploy, με καθαρή αιτιολογία.
      evaluate(spec) {
        const findings = [];
        for (const { container, path } of allContainers(spec)) {
          const res = container.resources || {};
          for (const [g, k] of FIELDS) {
            const v = res[g] && res[g][k];
            if (v !== undefined && parseQuantity(v) === null) {
              findings.push({
                target: `${path}.resources.${g}.${k}`, container: container.name, actual: v, expected: null,
                compliant: false, reason: `"${v}" is not a valid Kubernetes quantity`,
              });
            }
          }
          for (const k of ['cpu', 'memory']) {
            const req = res.requests && res.requests[k];
            const lim = res.limits && res.limits[k];
            if (req !== undefined && lim !== undefined && parseQuantity(req) !== null && parseQuantity(lim) !== null
              && parseQuantity(req) > parseQuantity(lim)) {
              findings.push({
                target: `${path}.resources.requests.${k}`, container: container.name, actual: req, expected: `<= ${lim}`,
                compliant: false, reason: `requests.${k} (${req}) is greater than limits.${k} (${lim})`,
              });
            }
          }
        }
        return findings.length ? findings : [{
          target: 'spec.containers[*].resources', actual: null, expected: null, compliant: true,
        }];
      },
    },
  ],
  parseQuantity,
};
