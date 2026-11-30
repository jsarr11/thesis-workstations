// ISO/IEC 27001:2022 A.8.12 Data leakage prevention
// (1) Root filesystem μόνο για ανάγνωση (NSA/CISA Kubernetes Hardening Guide· CIS Docker Benchmark, read-only root
// filesystem): ούτε ο χρήστης ούτε κακόβουλος κώδικας αλλάζει τα προγράμματα του image ή κρύβει αρχεία σε αυτό.
// Ο χρήστης γράφει μόνο σε εγγράψιμους φακέλους (emptyDir) που ορίζει η πλατφόρμα ανά profile (params).
// (2) Κανένα secret γραμμένο ως απλό κείμενο μέσα στο manifest.
// (3) Τα secrets δεν περνούν ως μεταβλητές περιβάλλοντος (CIS Kubernetes Benchmark v1.8, §5.4.1): οι μεταβλητές
// διαρρέουν εύκολα (logs, crash dumps, /proc/<pid>/environ, child processes)· τα secrets μπαίνουν ως αρχεία.
const { allContainers } = require('../workload');

const DEFAULTS = { writable: ['/tmp'] };
const PATH = /^\/[A-Za-z0-9._-]+(\/[A-Za-z0-9._-]+)*$/; // απόλυτο path, χωρίς κενά και χωρίς τελικό "/"
const SYSTEM = ['/bin', '/sbin', '/lib', '/lib64', '/usr', '/etc', '/proc', '/sys', '/dev', '/boot', '/run', '/var/run'];
const VOLUME_PREFIX = 'a812-writable';
// Ονόματα μεταβλητών που δηλώνουν κωδικό ή κλειδί (όχι το PWD, που είναι ο τρέχων φάκελος).
const SECRET_NAME = /(PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|CREDENTIAL)/i;

// params: { writable: [...] } ή κείμενο "writable=/home/workspace, /tmp" (π.χ. από τη στήλη τιμής του checklist).
// Ένας εγγράψιμος φάκελος πάνω σε φάκελο του συστήματος θα έκρυβε τα αρχεία του image: απορρίπτεται, όπως και κάθε
// άκυρο path· με άκυρες παραμέτρους ο κανόνας μπλοκάρει αντί να μαντέψει.
function params(raw) {
  const errors = [];
  let given;
  if (typeof raw === 'string' && raw.trim()) {
    for (const part of raw.split(/[,;]/).map((s) => s.trim()).filter(Boolean)) {
      const kv = part.match(/^writable\s*=\s*(\S+)$/);
      if (kv) given = [...(given || []), kv[1]];
      else if (given && part.startsWith('/')) given.push(part); // συνέχεια της λίστας: "writable=/a, /b"
      else errors.push(`Unrecognised parameter "${part}"`);
    }
  } else if (raw && typeof raw === 'object' && raw.writable !== undefined) {
    given = Array.isArray(raw.writable) ? raw.writable.map(String) : [String(raw.writable)];
  }
  const values = { writable: [...DEFAULTS.writable] };
  if (given) {
    const ok = [];
    for (const p of given) {
      if (!PATH.test(p) || p.split('/').includes('..')) errors.push(`Invalid writable path "${p}"`);
      else if (SYSTEM.some((s) => p === s || p.startsWith(`${s}/`))) errors.push(`Writable path "${p}" would hide system files of the image`);
      else if (!ok.includes(p)) ok.push(p);
    }
    values.writable = ok;
  }
  const source = given ? 'platform' : 'engine-default';
  return { values, source, errors };
}

const invalid = (p) => (p.errors.length ? `Invalid parameters for this rule: ${p.errors.join('; ')}` : null);

// Τα secrets που φτάνουν σε ένα container ως μεταβλητές: env[].valueFrom.secretKeyRef και envFrom[].secretRef.
function secretEnv(container) {
  const refs = [];
  (container.env || []).forEach((e, i) => {
    const ref = e && e.valueFrom && e.valueFrom.secretKeyRef;
    if (ref) refs.push({ field: `env[${i}]`, name: e.name, secret: ref.name });
  });
  (container.envFrom || []).forEach((e, i) => {
    if (e && e.secretRef) refs.push({ field: `envFrom[${i}]`, secret: e.secretRef.name });
  });
  return refs;
}

module.exports = {
  id: 'A.8.12',
  title: 'Data leakage prevention',
  iso: { standard: 'ISO/IEC 27001:2022', control: 'A.8.12', name: 'Data leakage prevention' },
  source: 'CIS Kubernetes Benchmark v1.8, §5.4.1 (Secrets as files, not environment variables); NSA/CISA Kubernetes Hardening Guide and CIS Docker Benchmark (read-only root file system); no plain-text secrets in manifests',
  description: 'Data leakage prevention measures shall be applied to systems, networks and any other devices that process, store or transmit sensitive information.',
  params,
  checks: [
    {
      id: 'A812-1',
      title: 'Containers must run with a read-only root file system and write only to declared volumes',
      remediation: 'auto',
      // Λείπει → readOnlyRootFilesystem: true και ένα emptyDir για κάθε εγγράψιμο φάκελο του profile που δεν έχει
      // ήδη volume. Ρητό false είναι επιλογή του καλούντος και δεν αλλάζει σιωπηλά: block.
      evaluate(spec, p = params()) {
        return allContainers(spec).map(({ container, path }) => {
          const ro = (container.securityContext || {}).readOnlyRootFilesystem;
          const actual = ro === undefined ? null : ro;
          const finding = {
            target: `${path}.securityContext.readOnlyRootFilesystem`,
            container: container.name,
            actual,
            expected: true,
            compliant: ro === true,
          };
          if (finding.compliant) return finding;
          if (invalid(p)) finding.reason = invalid(p);
          else if (ro === false) finding.reason = 'The container asks for a writable root file system (readOnlyRootFilesystem: false); remove it and declare writable volumes instead';
          else {
            finding.fix = () => {
              const volumes = spec.volumes || [];
              const mounts = container.volumeMounts || [];
              const names = new Set(volumes.map((v) => v.name));
              const add = { volumes: [], mounts: [] };
              for (const dir of p.values.writable) {
                if (mounts.some((m) => m.mountPath === dir)) continue; // υπάρχει ήδη volume σε αυτό το path
                let i = 0;
                while (names.has(`${VOLUME_PREFIX}-${i}`)) i += 1;
                const name = `${VOLUME_PREFIX}-${i}`;
                names.add(name);
                add.volumes.push({ name, emptyDir: {} });
                add.mounts.push({ name, mountPath: dir });
              }
              if (add.volumes.length) spec.volumes = [...volumes, ...add.volumes];
              if (add.mounts.length) container.volumeMounts = [...mounts, ...add.mounts];
              container.securityContext = { ...container.securityContext, readOnlyRootFilesystem: true };
              return true;
            };
          }
          return finding;
        });
      },
    },

    {
      id: 'A812-2',
      title: 'Manifests must not contain secrets in plain text',
      remediation: 'block',
      // Μεταβλητή με όνομα κωδικού/κλειδιού και ρητή τιμή (value): το secret είναι γραμμένο μέσα στο manifest, άρα και
      // σε όποιον το διαβάζει (Git, logs, API). Η τιμή ΔΕΝ γράφεται στο report, μόνο το όνομα της μεταβλητής.
      evaluate(spec) {
        const findings = [];
        for (const { container, path } of allContainers(spec)) {
          (container.env || []).forEach((e, i) => {
            if (e && typeof e.value === 'string' && e.value !== '' && SECRET_NAME.test(e.name || '')) {
              findings.push({
                target: `${path}.env[${i}].value`,
                container: container.name,
                actual: `${e.name} (plain-text value, not recorded)`,
                expected: null,
                compliant: false,
                reason: `Environment variable "${e.name}" holds a secret in plain text; store it in a Secret and mount it as a file`,
              });
            }
          });
        }
        return findings.length ? findings : [{
          target: 'spec.containers[*].env[*].value',
          actual: null,
          expected: null,
          compliant: true,
        }];
      },
    },

    {
      id: 'CIS-5.4.1',
      title: 'Prefer using Secrets as files over Secrets as environment variables',
      remediation: 'block',
      // Η μετατροπή σε αρχείο αλλάζει τον τρόπο που η εφαρμογή διαβάζει το secret, άρα δεν γίνεται αυτόματα: block.
      evaluate(spec) {
        const findings = [];
        for (const { container, path } of allContainers(spec)) {
          for (const ref of secretEnv(container)) {
            findings.push({
              target: `${path}.${ref.field}`,
              container: container.name,
              actual: ref.name ? `${ref.name} ← secret ${ref.secret}` : `secret ${ref.secret}`,
              expected: null,
              compliant: false,
              reason: `Secret "${ref.secret}" is passed as an environment variable; mount it as a read-only file instead`,
            });
          }
        }
        return findings.length ? findings : [{
          target: 'spec.containers[*].env[*].valueFrom.secretKeyRef, spec.containers[*].envFrom[*].secretRef',
          actual: null,
          expected: null,
          compliant: true,
        }];
      },
    },
  ],
};
