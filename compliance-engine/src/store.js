// Αποδεικτικά του εργαλείου: ένα αρχείο JSON ανά report και ημερήσιο log αποφάσεων (JSON Lines, μόνο προσθήκες).
const fs = require('fs');
const path = require('path');
const { sha256 } = require('./canonical');

const REPORT_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

function createStore(dataDir) {
  const reportsDir = path.join(dataDir, 'reports');
  const logsDir = path.join(dataDir, 'logs');
  fs.mkdirSync(reportsDir, { recursive: true, mode: 0o750 });
  fs.mkdirSync(logsDir, { recursive: true, mode: 0o750 });

  // Γράφει το report ατομικά (tmp + rename) και επιστρέφει το SHA-256 των bytes που αποθηκεύτηκαν.
  function saveReport(report) {
    const body = `${JSON.stringify(report, null, 2)}\n`;
    const file = path.join(reportsDir, `${report.report_id}.json`);
    fs.writeFileSync(`${file}.tmp`, body, { mode: 0o640 });
    fs.renameSync(`${file}.tmp`, file);
    const hash = sha256(body);

    const day = report.generated_at.slice(0, 10);
    const line = {
      timestamp: report.generated_at,
      report_id: report.report_id,
      report_sha256: hash,
      decision: report.decision,
      subject: { kind: report.subject.kind, name: report.subject.name, namespace: report.subject.namespace },
      context: report.subject.context,
      rules: report.rules.map((r) => ({ rule: r.rule, enabled: r.enabled, outcome: r.outcome })),
      summary: report.summary,
    };
    fs.appendFileSync(path.join(logsDir, `decisions-${day}.jsonl`), `${JSON.stringify(line)}\n`, { mode: 0o640 });
    return hash;
  }

  // Επιστρέφει τα αυτούσια bytes του report (ώστε ο καλών να μπορεί να ελέγξει το SHA-256), ή null.
  function readReport(reportId) {
    if (!REPORT_ID.test(reportId)) return null;
    const file = path.join(reportsDir, `${reportId}.json`);
    return fs.existsSync(file) ? fs.readFileSync(file) : null;
  }

  // ---------- Επανεξέταση του cluster (cluster-logs) ----------
  const clusterDir = path.join(dataDir, 'cluster');
  fs.mkdirSync(clusterDir, { recursive: true, mode: 0o750 });

  // Το τελευταίο scan (για την ενότητα "Έλεγχος cluster" κάθε workspace-logs)
  let latestCluster = null;
  for (const name of fs.readdirSync(clusterDir).filter((f) => f.endsWith('.json'))) {
    const body = fs.readFileSync(path.join(clusterDir, name), 'utf8');
    try {
      const report = JSON.parse(body);
      if (!latestCluster || report.generated_at > latestCluster.report.generated_at) latestCluster = { report, sha256: sha256(body) };
    } catch (_) { /* μη έγκυρο αρχείο: αγνοείται */ }
  }

  function saveClusterReport(report) {
    const body = `${JSON.stringify(report, null, 2)}\n`;
    const file = path.join(clusterDir, `${report.scan_id}.json`);
    fs.writeFileSync(`${file}.tmp`, body, { mode: 0o640 });
    fs.renameSync(`${file}.tmp`, file);
    const hash = sha256(body);
    latestCluster = { report, sha256: hash };

    const line = {
      timestamp: report.generated_at,
      type: 'cluster-review',
      scan_id: report.scan_id,
      report_sha256: hash,
      status: report.status,
      trigger: report.trigger,
      requested_by: report.requested_by,
      summary: report.summary,
    };
    fs.appendFileSync(path.join(logsDir, `decisions-${report.generated_at.slice(0, 10)}.jsonl`), `${JSON.stringify(line)}\n`, { mode: 0o640 });
    return hash;
  }

  function readClusterReport(scanId) {
    if (!REPORT_ID.test(scanId)) return null;
    const file = path.join(clusterDir, `${scanId}.json`);
    return fs.existsSync(file) ? fs.readFileSync(file) : null;
  }

  const latestClusterReport = () => latestCluster;

  // ---------- A.8.7: σαρώσεις των images για malware (image-logs) ----------
  // Τα γράφει και το CLI του deploy.sh (άλλη διεργασία), γι' αυτό διαβάζονται από τον δίσκο σε κάθε αναζήτηση.
  const imagesDir = path.join(dataDir, 'images');
  fs.mkdirSync(imagesDir, { recursive: true, mode: 0o750 });

  function saveImageScan(report) {
    const body = `${JSON.stringify(report, null, 2)}
`;
    const file = path.join(imagesDir, `${report.scan_id}.json`);
    fs.writeFileSync(`${file}.tmp`, body, { mode: 0o640 });
    fs.renameSync(`${file}.tmp`, file);
    const hash = sha256(body);
    const line = {
      timestamp: report.generated_at,
      type: 'malware-scan',
      scan_id: report.scan_id,
      report_sha256: hash,
      status: report.status,
      trigger: report.trigger,
      requested_by: report.requested_by,
      summary: report.summary,
      images: report.images.map((r) => ({ image: r.image, digest: r.digest, status: r.status })),
    };
    fs.appendFileSync(path.join(logsDir, `decisions-${report.generated_at.slice(0, 10)}.jsonl`), `${JSON.stringify(line)}
`, { mode: 0o640 });
    return hash;
  }

  function readImageScan(scanId) {
    if (!REPORT_ID.test(scanId)) return null;
    const file = path.join(imagesDir, `${scanId}.json`);
    return fs.existsSync(file) ? fs.readFileSync(file) : null;
  }

  // Όλα τα αποτελέσματα για ένα image (ref) και, αν δοθεί, ένα digest, από το νεότερο στο παλαιότερο.
  function imageResults(ref, digest) {
    const out = [];
    for (const name of fs.readdirSync(imagesDir).filter((f) => f.endsWith('.json'))) {
      const body = fs.readFileSync(path.join(imagesDir, name), 'utf8');
      let report;
      try { report = JSON.parse(body); } catch (_) { continue; }
      for (const r of report.images || []) {
        if (r.ref !== ref || (digest && r.digest !== digest)) continue;
        out.push({
          scan_id: report.scan_id,
          report_sha256: sha256(body),
          scanned_at: report.generated_at,
          image: r.image,
          ref: r.ref,
          digest: r.digest,
          status: r.status,
          infected_count: r.infected_count || 0,
          infected_files: r.infected_files || [],
          ...(r.reason ? { reason: r.reason } : {}),
          scanner: report.scanner ? { image: report.scanner.image, version: report.scanner.version, database: report.scanner.database } : null,
        });
      }
    }
    return out.sort((a, b) => (a.scanned_at < b.scanned_at ? 1 : -1));
  }

  // Το τελευταίο οριστικό αποτέλεσμα (CLEAN ή INFECTED). Μια σάρωση που απέτυχε δεν ακυρώνει ένα προηγούμενο αποτέλεσμα.
  const latestImageResult = (ref, digest) => imageResults(ref, digest).find((r) => r.status === 'CLEAN' || r.status === 'INFECTED') || null;
  const latestImageError = (ref, digest) => imageResults(ref, digest).find((r) => r.status === 'ERROR') || null;

  return {
    saveReport, readReport, saveClusterReport, readClusterReport, latestClusterReport,
    saveImageScan, readImageScan, latestImageResult, latestImageError,
  };
}

module.exports = { createStore };
