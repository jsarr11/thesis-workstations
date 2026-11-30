// ISO/IEC 27001:2022 A.8.2 Privileged access rights
// Τα containers δεν παίρνουν προνόμια του Linux: CIS Kubernetes Benchmark v1.8, §5.2.2 (privileged), §5.2.8 (NET_RAW),
// §5.2.9 (added capabilities), §5.2.10 (capabilities assigned). Χωρίς ρύθμιση, το container runtime δίνει ένα
// προεπιλεγμένο σύνολο capabilities (π.χ. CHOWN, SETUID, NET_RAW). Ο κανόνας τα αφαιρεί όλα (drop: ["ALL"]) και
// μπλοκάρει κάθε ρητό αίτημα για προνόμια, που δεν αλλάζει σιωπηλά.
const { allContainers } = require('../workload');

// Επιτρέπεται μόνο αυτό, όπως και στο επίπεδο "restricted" των Pod Security Standards (θύρες κάτω από 1024).
const ALLOWED_ADD = ['NET_BIND_SERVICE'];

// Το Kubernetes δέχεται τα ονόματα με ή χωρίς το πρόθεμα CAP_.
const capName = (c) => String(c).toUpperCase().replace(/^CAP_/, '');
const addedCaps = (container) => (((container.securityContext || {}).capabilities || {}).add || []);

// Έλεγχος των capabilities που προσθέτει ρητά κάθε container: block, αφού το container τα ζήτησε για κάποιο λόγο
// και η αφαίρεσή τους μπορεί να το χαλάσει. Το "ALL" τα δίνει όλα, οπότε πιάνεται και από τα δύο checks.
function addedCapsCheck(id, title, isViolation, reason) {
  return {
    id,
    title,
    remediation: 'block',
    evaluate(spec) {
      const findings = [];
      for (const { container, path } of allContainers(spec)) {
        const bad = addedCaps(container).filter((c) => isViolation(capName(c)));
        if (bad.length) {
          findings.push({
            target: `${path}.securityContext.capabilities.add`,
            container: container.name,
            actual: bad,
            expected: null,
            compliant: false,
            reason,
          });
        }
      }
      return findings.length ? findings : [{
        target: 'spec.containers[*].securityContext.capabilities.add',
        actual: null,
        expected: null,
        compliant: true,
      }];
    },
  };
}

module.exports = {
  id: 'A.8.2',
  title: 'Privileged access rights',
  iso: { standard: 'ISO/IEC 27001:2022', control: 'A.8.2', name: 'Privileged access rights' },
  source: 'CIS Kubernetes Benchmark v1.8, §5.2.2, §5.2.8, §5.2.9, §5.2.10 (privileged containers and Linux capabilities)',
  description: 'The allocation and use of privileged access rights shall be restricted and managed.',
  checks: [
    {
      id: 'CIS-5.2.10',
      title: 'Minimize the admission of containers with capabilities assigned (drop ALL)',
      remediation: 'auto',
      // Αν λείπει το drop: ["ALL"], το container κρατά τα προεπιλεγμένα capabilities του runtime.
      // Διόρθωση: drop: ["ALL"] σε κάθε container. Τυχόν άλλα drop είναι περιττά, αφού το ALL τα περιέχει.
      evaluate(spec) {
        return allContainers(spec).map(({ container, path }) => {
          const caps = (container.securityContext || {}).capabilities || {};
          const actual = caps.drop === undefined ? null : caps.drop;
          return {
            target: `${path}.securityContext.capabilities.drop`,
            container: container.name,
            actual,
            expected: ['ALL'],
            // Ακριβώς "ALL", όπως το ελέγχει και το επίπεδο "restricted" (π.χ. το "all" διορθώνεται σε "ALL").
            compliant: Array.isArray(caps.drop) && caps.drop.includes('ALL'),
            fix: () => {
              const sc = container.securityContext || {};
              container.securityContext = { ...sc, capabilities: { ...sc.capabilities, drop: ['ALL'] } };
              return ['ALL'];
            },
          };
        });
      },
    },

    {
      id: 'CIS-5.2.2',
      title: 'Minimize the admission of privileged containers',
      remediation: 'block',
      // privileged: true δίνει στο container όλα τα capabilities και πρόσβαση στις συσκευές του host. Είναι ρητή
      // επιλογή του καλούντος, οπότε δεν γίνεται σιωπηλά false: το deployment μπλοκάρεται.
      evaluate(spec) {
        const findings = [];
        for (const { container, path } of allContainers(spec)) {
          if ((container.securityContext || {}).privileged === true) {
            findings.push({
              target: `${path}.securityContext.privileged`,
              container: container.name,
              actual: true,
              expected: false,
              compliant: false,
              reason: 'Privileged containers get all capabilities and access to the host devices; remove privileged: true',
            });
          }
        }
        return findings.length ? findings : [{
          target: 'spec.containers[*].securityContext.privileged',
          actual: null,
          expected: false,
          compliant: true,
        }];
      },
    },

    addedCapsCheck(
      'CIS-5.2.8',
      'Minimize the admission of containers with the NET_RAW capability',
      (c) => c === 'NET_RAW' || c === 'ALL',
      'NET_RAW allows raw packets (e.g. spoofing on the Pod network); remove it from capabilities.add',
    ),

    addedCapsCheck(
      'CIS-5.2.9',
      'Minimize the admission of containers with added capabilities',
      (c) => c !== 'NET_RAW' && !ALLOWED_ADD.includes(c),
      'Added capabilities give root-like powers to the container; remove them from capabilities.add (only NET_BIND_SERVICE is allowed)',
    ),
  ],
};
