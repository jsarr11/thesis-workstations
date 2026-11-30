// ISO/IEC 27001:2022 A.8.27, CIS Kubernetes 5.1.5 και 5.1.6: οι λογαριασμοί default των namespaces να μη δίνουν
// αυτόματα token του Kubernetes στα Pods. Ένα Pod που δεν μιλά με το API (όπως τα workstations) δεν χρειάζεται token·
// αν παραβιαστεί, ένα token θα ήταν το πρώτο βήμα προς το cluster. Εξαίρεση το kube-system (εκεί τα Pods του k3s).
// Τρέχει από το deploy.sh σε κάθε deploy (node src/harden.js)· ξανά και ξανά χωρίς αλλαγή, αν όλα είναι ήδη σωστά.
// Μόνο αυτή η αλλαγή, και μόνο στους λογαριασμούς default· η επανεξέταση του cluster ελέγχει ότι κράτησε.
const { execFile } = require('child_process');

const EXEMPT = ['kube-system'];
const PATCH = JSON.stringify({ automountServiceAccountToken: false });

function createKubectl({ kubectl = 'kubectl', kubeconfig = '' } = {}, exec = execFile) {
  const [command, ...baseArgs] = kubectl.split(' ').filter(Boolean);
  return (args) => new Promise((resolve, reject) => {
    const env = { ...process.env, ...(kubeconfig ? { KUBECONFIG: kubeconfig } : {}) };
    exec(command, [...baseArgs, ...args], { env, timeout: 60000, windowsHide: true }, (err, stdout, stderr) => {
      if (err) {
        err.message = `kubectl ${args[0]} failed: ${(stderr || err.message).toString().trim()}`;
        return reject(err);
      }
      return resolve(stdout.toString());
    });
  });
}

// Επιστρέφει ποιοι λογαριασμοί άλλαξαν και ποιοι ήταν ήδη σωστοί.
async function hardenDefaultServiceAccounts(kubectl) {
  const list = JSON.parse(await kubectl(['get', 'serviceaccounts', '--all-namespaces', '--field-selector', 'metadata.name=default', '-o', 'json']));
  const result = { patched: [], already: [], exempt: [] };
  for (const sa of list.items || []) {
    const ns = sa.metadata.namespace;
    if (EXEMPT.includes(ns)) result.exempt.push(ns);
    else if (sa.automountServiceAccountToken === false) result.already.push(ns);
    else {
      await kubectl(['patch', 'serviceaccount', 'default', '-n', ns, '--type', 'merge', '-p', PATCH]);
      result.patched.push(ns);
    }
  }
  return result;
}

if (require.main === module) {
  const { loadConfig } = require('./config');
  const config = loadConfig();
  hardenDefaultServiceAccounts(createKubectl(config.cluster))
    .then((r) => {
      console.log(`[HARDEN] default service accounts without automatic token: patched [${r.patched.join(', ')}], `
        + `already [${r.already.join(', ')}], exempt [${r.exempt.join(', ')}]`);
    })
    .catch((err) => {
      console.error(`[HARDEN] ${err.message}`);
      process.exit(1);
    });
}

module.exports = { hardenDefaultServiceAccounts, createKubectl, EXEMPT };
