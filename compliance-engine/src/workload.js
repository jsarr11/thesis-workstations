// Εντοπισμός του Pod spec μέσα σε κάθε είδος Kubernetes workload.
const POD_TEMPLATE_KINDS = ['Deployment', 'StatefulSet', 'DaemonSet', 'ReplicaSet', 'Job'];

class UnsupportedManifestError extends Error {}

function getPodSpec(manifest) {
  if (!manifest || typeof manifest !== 'object') throw new UnsupportedManifestError('Manifest must be a JSON object');
  const { kind } = manifest;
  let spec;
  if (kind === 'Pod') spec = manifest.spec;
  else if (POD_TEMPLATE_KINDS.includes(kind)) spec = manifest.spec && manifest.spec.template && manifest.spec.template.spec;
  else if (kind === 'CronJob') spec = manifest.spec && manifest.spec.jobTemplate && manifest.spec.jobTemplate.spec
    && manifest.spec.jobTemplate.spec.template && manifest.spec.jobTemplate.spec.template.spec;
  else throw new UnsupportedManifestError(`Unsupported kind: ${kind || '(missing)'} — expected a Pod or a workload with a Pod template`);

  if (!spec || !Array.isArray(spec.containers) || spec.containers.length === 0) {
    throw new UnsupportedManifestError(`${kind} has no Pod spec with containers`);
  }
  return spec;
}

// Το metadata των Pods που θα δημιουργηθούν (labels κ.λπ.) και η διαδρομή του: του ίδιου του Pod ή του Pod template.
// Επιστρέφει και το αντικείμενο που το περιέχει, ώστε μια διόρθωση να το δημιουργήσει αν λείπει.
function getPodMetadata(manifest) {
  let holder = manifest;
  let path = 'metadata';
  if (POD_TEMPLATE_KINDS.includes(manifest.kind)) { holder = manifest.spec.template; path = 'spec.template.metadata'; }
  else if (manifest.kind === 'CronJob') { holder = manifest.spec.jobTemplate.spec.template; path = 'spec.jobTemplate.spec.template.metadata'; }
  return { holder, metadata: holder.metadata || {}, path };
}

// Όλα τα containers (κανονικά και init) με τη διαδρομή τους, για αναφορά στο report.
function allContainers(spec) {
  const list = [];
  for (const group of ['initContainers', 'containers']) {
    (spec[group] || []).forEach((container, index) => list.push({ container, path: `spec.${group}[${index}]`, name: container.name }));
  }
  return list;
}

module.exports = { getPodSpec, getPodMetadata, allContainers, UnsupportedManifestError };
