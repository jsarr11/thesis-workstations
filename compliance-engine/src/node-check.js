// ISO/IEC 27001:2022 A.8.27 Secure system architecture: σωστή μέτρηση του cluster review.
// Στο k3s ο API server, ο controller manager, ο scheduler και ο kubelet τρέχουν μέσα στη διεργασία k3s, και τα ορίσματά
// τους φαίνονται μόνο στο log της υπηρεσίας ("Running kube-apiserver --..."). Το kube-bench τα διαβάζει με το journalctl
// του κόμβου, που όμως δεν τρέχει μέσα στο container του (λείπουν οι βιβλιοθήκες του κόμβου): τότε γράφει FAIL χωρίς να
// έχει μετρήσει τίποτα. Ο engine τρέχει στον ίδιο κόμβο, διαβάζει το ίδιο log με το journalctl του κόμβου και ξαναμετρά
// ΜΟΝΟ αυτούς τους ελέγχους, με τα κριτήρια του kube-bench (k3s CIS). Ό,τι δεν μετρηθεί μένει όπως το έγραψε το kube-bench.
const { spawn } = require('child_process');
const readline = require('readline');

const STRONG_CIPHERS = [
  'TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384', 'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384',
  'TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256', 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256',
  'TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305', 'TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305',
  'TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256', 'TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256',
  'TLS_AES_128_GCM_SHA256', 'TLS_AES_256_GCM_SHA384', 'TLS_CHACHA20_POLY1305_SHA256',
];

// Κριτήρια: v = η τιμή του ορίσματος ή undefined αν λείπει. Επιστρέφουν true για συμμόρφωση.
const list = (v) => (v === undefined ? [] : v.split(','));
const set = (v) => v !== undefined && v !== '';
const equals = (x) => ({ expected: x, test: (v) => v === x });
const isSet = () => ({ expected: '(set)', test: set });
const bothSet = () => ({ expected: '(both set)', test: (vs) => vs.every(set) }); // π.χ. πιστοποιητικό και κλειδί
const includes = (x) => ({ expected: `includes ${x}`, test: (v) => list(v).includes(x) });
const excludes = (x, required) => ({ expected: `does not include ${x}`, test: (v) => (v === undefined ? !required : !list(v).includes(x)) });

// Οι έλεγχοι του k3s CIS (kube-bench) που διαβάζουν τα ορίσματα ΜΟΝΟ από το journalctl. Όταν το journalctl δεν τρέχει,
// κάποιοι γράφουν το λάθος (failed to run) και κάποιοι απλώς δεν βρίσκουν την τιμή (1.2.4, 1.2.22, 1.2.24): σε κάθε
// περίπτωση FAIL χωρίς μέτρηση. Οι χειροκίνητοι (Manual: 1.2.9, 1.2.27, 1.3.1, 3.2.1) δεν αλλάζουν: μένουν WARN.
const CHECKS = {
  '1.2.1': { component: 'kube-apiserver', flag: 'anonymous-auth', ...equals('false') },
  '1.2.4': { component: 'kube-apiserver', flag: ['kubelet-client-certificate', 'kubelet-client-key'], ...bothSet() },
  '1.2.5': { component: 'kube-apiserver', flag: 'kubelet-certificate-authority', ...isSet() },
  '1.2.6': { component: 'kube-apiserver', flag: 'authorization-mode', ...excludes('AlwaysAllow', true) },
  '1.2.7': { component: 'kube-apiserver', flag: 'authorization-mode', ...includes('Node') },
  '1.2.8': { component: 'kube-apiserver', flag: 'authorization-mode', ...includes('RBAC') },
  '1.2.10': { component: 'kube-apiserver', flag: 'enable-admission-plugins', ...excludes('AlwaysAdmit', false) },
  '1.2.14': { component: 'kube-apiserver', flag: 'enable-admission-plugins', ...includes('NodeRestriction') },
  '1.2.15': { component: 'kube-apiserver', flag: 'profiling', ...equals('false') },
  '1.2.22': { component: 'kube-apiserver', flag: 'service-account-key-file', ...isSet() },
  '1.2.24': { component: 'kube-apiserver', flag: ['tls-cert-file', 'tls-private-key-file'], ...bothSet() },
  '1.2.25': { component: 'kube-apiserver', flag: 'client-ca-file', ...isSet() },
  '1.2.26': {
    component: 'kube-apiserver',
    flag: 'etcd-cafile',
    ...isSet(),
    // Χωρίς etcd (k3s με SQLite μέσω kine, σε τοπικό unix socket) δεν υπάρχει etcd για να έχει CA: δεν ισχύει.
    notApplicable: (flags) => ((flags['etcd-servers'] || '').startsWith('unix://') ? `--etcd-servers=${flags['etcd-servers']}` : null),
  },
  '1.2.29': {
    component: 'kube-apiserver',
    flag: 'tls-cipher-suites',
    expected: 'only strong cipher suites',
    test: (v) => v !== undefined && list(v).every((c) => STRONG_CIPHERS.includes(c)),
  },
  '1.3.2': { component: 'kube-controller-manager', flag: 'profiling', ...equals('false') },
  '1.3.3': { component: 'kube-controller-manager', flag: 'use-service-account-credentials', ...equals('true') },
  '1.3.4': { component: 'kube-controller-manager', flag: 'service-account-private-key-file', ...isSet() },
  '1.3.5': { component: 'kube-controller-manager', flag: 'root-ca-file', ...isSet() },
  '1.4.1': { component: 'kube-scheduler', flag: 'profiling', ...equals('false') },
  '1.4.2': { component: 'kube-scheduler', flag: 'bind-address', ...equals('127.0.0.1') },
  '4.2.4': { component: 'kubelet', flag: 'read-only-port', ...equals('0') },
};
const COMPONENTS = [...new Set(Object.values(CHECKS).map((c) => c.component))];
const METHOD = 'journalctl -b -u k3s -u k3s-agent on the node (the last "Running <component>" line of each component)';
const REASON_MAX = 300;

const isJournalFailure = (r) => typeof r.reason === 'string' && r.reason.startsWith('failed to run: "journalctl');

// Από τις γραμμές του log κρατά, για κάθε συστατικό, τα ορίσματα της τελευταίας εκκίνησής του.
function parseLines(lines) {
  const found = {};
  for (const line of lines) {
    for (const component of COMPONENTS) {
      const marker = `Running ${component} `;
      const at = line.indexOf(marker);
      if (at < 0) continue;
      const flags = {};
      for (const token of line.slice(at + marker.length).replace(/"\s*$/, '').split(/\s+/)) {
        const m = token.match(/^--([A-Za-z0-9-]+)(?:=(.*))?$/);
        if (m) flags[m[1]] = m[2] === undefined ? 'true' : m[2];
      }
      found[component] = flags;
    }
  }
  return found;
}

// Διαβάζει το log του k3s στον κόμβο γραμμή-γραμμή (το log μπορεί να είναι μεγάλο). Σταθερή εντολή, χωρίς shell.
function readNodeArgs({ command = 'journalctl', spawnFn = spawn, timeoutMs = 60000 } = {}) {
  return new Promise((resolve) => {
    let child;
    try {
      child = spawnFn(command, ['-b', '-u', 'k3s', '-u', 'k3s-agent', '--no-pager', '-o', 'cat'], { windowsHide: true });
    } catch (err) {
      resolve({ components: {}, error: err.message });
      return;
    }
    const lines = [];
    let done = false;
    let timer = null;
    const finish = (error) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      resolve({ components: parseLines(lines), ...(error ? { error } : {}) });
    };
    timer = setTimeout(() => { child.kill(); finish(`${command} did not finish within ${timeoutMs / 1000}s`); }, timeoutMs);
    child.on('error', (err) => finish(`${command} could not run: ${err.message}`));
    const rl = readline.createInterface({ input: child.stdout });
    rl.on('line', (line) => { if (line.includes('Running ')) lines.push(line); });
    child.on('close', (code) => finish(code === 0 ? null : `${command} exited with code ${code}`));
  });
}

// Ξαναμετρά τους ελέγχους του πίνακα που το kube-bench δεν βρήκε σωστούς: η μόνη πηγή τους είναι το log του k3s, άρα
// ένα FAIL του kube-bench εδώ είναι είτε αληθινό είτε αποτυχία του journalctl· η μέτρηση στον κόμβο τα ξεχωρίζει.
// Επιστρέφει νέα λίστα αποτελεσμάτων και τα IDs που ξαναμετρήθηκαν. Τα πολύ μεγάλα μηνύματα λάθους συντομεύονται.
function recheck(results, components) {
  const rechecked = [];
  const out = results.map((r) => {
    const check = CHECKS[r.id];
    const flags = check && components[check.component];
    if (!flags || r.status === 'PASS' || r.status === 'INFO') {
      return r.reason && r.reason.length > REASON_MAX ? { ...r, reason: `${r.reason.slice(0, REASON_MAX)}… (shortened)` } : r;
    }
    const na = check.notApplicable && check.notApplicable(flags);
    if (na) {
      rechecked.push(r.id);
      const { reason, remediation, ...rest } = r;
      return {
        ...rest,
        status: 'INFO',
        kube_bench_status: r.status,
        checked_by: 'compliance-engine on the node',
        observed: na,
        expected: 'not applicable: no etcd (the k3s datastore is reached over a local socket)',
      };
    }
    const names = [].concat(check.flag);
    const values = names.map((n) => flags[n]);
    const pass = check.test(Array.isArray(check.flag) ? values : values[0]);
    rechecked.push(r.id);
    const { reason, remediation, ...rest } = r;
    return {
      ...rest,
      status: pass ? 'PASS' : 'FAIL',
      kube_bench_status: r.status,
      checked_by: 'compliance-engine on the node',
      observed: names.map((n, i) => (values[i] === undefined ? `--${n} not set` : `--${n}=${values[i]}`)).join(' '),
      expected: check.expected,
      ...(!pass && remediation ? { remediation } : {}),
    };
  });
  return { results: out, rechecked };
}

// Σύνολα ανά κατάσταση από τη λίστα (μετά την επαναμέτρηση δεν ισχύουν πια τα σύνολα του kube-bench).
function totals(results) {
  const count = (s) => results.filter((r) => r.status === s).length;
  return { pass: count('PASS'), fail: count('FAIL'), warn: count('WARN'), info: count('INFO') };
}

module.exports = { CHECKS, METHOD, parseLines, readNodeArgs, recheck, totals, isJournalFailure };
