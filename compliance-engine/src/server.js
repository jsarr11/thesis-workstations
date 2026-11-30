// HTTP API του Compliance Engine (Node.js http, χωρίς εξωτερικές βιβλιοθήκες).
//   GET  /health        δημόσιο
//   GET  /rules         κατάλογος κανόνων                              (API key)
//   POST /evaluate      { manifest, rules, context } → report + manifest (API key)
//   GET  /reports/:id   το αποθηκευμένο report, αυτούσιο                (API key)
//   POST /cluster/scan  επανεξέταση του cluster (kube-bench + PSA)     (API key)
//   GET  /cluster/latest           σύνοψη του τελευταίου scan          (API key)
//   GET  /cluster/reports/:id      το αποθηκευμένο cluster-logs        (API key)
//   POST /images/scan   A.8.7: σάρωση images για malware (ClamAV)    (API key)
//   GET  /images/scans/:id         το αποθηκευμένο image-logs          (API key)
const http = require('http');
const crypto = require('crypto');
const { loadConfig } = require('./config');
const { evaluate } = require('./engine');
const { createStore } = require('./store');
const { createCluster } = require('./cluster');
const { createMalwareScanner, imagesToScan, ScanBusyError } = require('./malware');
const { UnsupportedManifestError, getPodSpec, allContainers } = require('./workload');
const { RULES, RULESET_VERSION, describeRule } = require('./rules');
const { version: ENGINE_VERSION } = require('../package.json');

const MAX_BODY_BYTES = 1024 * 1024;

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function sendJson(res, status, body) {
  const data = JSON.stringify(body);
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': Buffer.byteLength(data), 'Cache-Control': 'no-store' });
  res.end(data);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        reject(new HttpError(413, 'Request body too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}'));
      } catch (_) {
        reject(new HttpError(400, 'Invalid JSON'));
      }
    });
    req.on('error', reject);
  });
}

// Σύγκριση σταθερού χρόνου (μέσω hash, ώστε να μη διαρρέει ούτε το μήκος του key)
function isAuthorized(req, apiKey) {
  const header = req.headers.authorization || '';
  const provided = header.startsWith('Bearer ') ? header.slice(7) : '';
  const a = crypto.createHash('sha256').update(provided).digest();
  const b = crypto.createHash('sha256').update(apiKey).digest();
  return provided.length > 0 && crypto.timingSafeEqual(a, b);
}

const DEFAULT_CLUSTER = {
  kubectl: 'kubectl', kubeconfig: '', namespaces: ['workstations'], scanNamespace: 'compliance-system',
  kubeBenchImage: 'docker.io/aquasec/kube-bench:v0.15.6', kubeBenchBenchmark: '', scanTimeoutSeconds: 300,
};

const clusterSummary = (report, sha) => ({
  scan_id: report.scan_id,
  report_sha256: sha,
  status: report.status,
  trigger: report.trigger,
  generated_at: report.generated_at,
  summary: report.summary,
  ...(report.error ? { error: report.error } : {}),
});

const DEFAULT_MALWARE = {
  image: 'docker.io/clamav/clamav:1.5.5', ctr: 'sudo -n k3s ctr', containerdNamespace: 'k8s.io', memoryRequest: '1Gi',
  memoryLimit: '2Gi', minAvailableMb: 1536, minFreeDiskMb: 1024, timeoutSeconds: 3600, rescanHours: 24, freshclam: true,
};

// Τα images όλων των containers του manifest (για τον A.8.7). Άκυρο manifest: κανένα (το απορρίπτει το evaluate).
function manifestImages(manifest) {
  try {
    return [...new Set(allContainers(getPodSpec(manifest)).map(({ container }) => container.image).filter(Boolean))];
  } catch (_) {
    return [];
  }
}

function createServer(config, { cluster, malware } = {}) {
  const store = createStore(config.dataDir);
  const clusterConfig = { ...DEFAULT_CLUSTER, ...(config.cluster || {}) };
  const clusterReviewer = cluster || createCluster(clusterConfig);
  const scanner = malware || createMalwareScanner({ dataDir: config.dataDir, cluster: clusterConfig, malware: { ...DEFAULT_MALWARE, ...(config.malware || {}) } });
  const rescanHours = (config.malware && config.malware.rescanHours) || DEFAULT_MALWARE.rescanHours;
  let scanRunning = false;

  // A.8.7: το digest και το τελευταίο αποτέλεσμα σάρωσης κάθε image. Σε λάθος, κάθε image το γράφει ως αιτία.
  async function imageScansFor(manifest) {
    const images = manifestImages(manifest);
    if (images.length === 0) return {};
    try {
      return await scanner.lookup(images, store);
    } catch (err) {
      return Object.fromEntries(images.map((image) => [image, { image, ref: null, digest: null, error: err.message }]));
    }
  }

  async function handle(req, res) {
    const url = new URL(req.url, 'http://localhost');

    if (req.method === 'GET' && url.pathname === '/health') {
      return sendJson(res, 200, { status: 'UP', engine: ENGINE_VERSION, ruleset: RULESET_VERSION, rules: RULES.map((r) => r.id) });
    }
    if (!isAuthorized(req, config.apiKey)) throw new HttpError(401, 'Invalid or missing API key');

    if (req.method === 'GET' && url.pathname === '/rules') {
      return sendJson(res, 200, { ruleset_version: RULESET_VERSION, rules: RULES.map(describeRule) });
    }

    if (req.method === 'POST' && url.pathname === '/evaluate') {
      const body = await readJsonBody(req);
      if (!body.manifest) throw new HttpError(400, 'Field "manifest" is required');
      if (body.rules !== undefined && !Array.isArray(body.rules)) throw new HttpError(400, 'Field "rules" must be an array');
      if (body.context !== undefined && (typeof body.context !== 'object' || Array.isArray(body.context))) {
        throw new HttpError(400, 'Field "context" must be an object');
      }
      let result;
      try {
        result = evaluate({
          manifest: body.manifest,
          rules: body.rules || [],
          context: body.context || {},
          clusterReview: store.latestClusterReport(),
          imageScans: await imageScansFor(body.manifest),
        });
      } catch (err) {
        if (err instanceof UnsupportedManifestError) throw new HttpError(422, err.message);
        throw err;
      }
      const { report, manifest } = result;
      const reportSha256 = store.saveReport(report);
      console.log(`[ENGINE] ${report.decision} ${report.subject.kind}/${report.subject.name || '-'} report=${report.report_id} `
        + `remediated=${report.summary.remediated} blocked=${report.summary.blocked} not_enforced=${report.summary.violations_not_enforced}`);
      return sendJson(res, 200, {
        report_id: report.report_id,
        report_sha256: reportSha256,
        decision: report.decision,
        compliant: report.compliant,
        summary: report.summary,
        rules: report.rules.map((r) => ({ rule: r.rule, enabled: r.enabled, outcome: r.outcome })),
        unknown_rules: report.unknown_rules, // κανόνες που έστειλε ο καλών αλλά δεν υπάρχουν στο εργαλείο
        manifest,
      });
    }

    // ---------- Επανεξέταση του cluster ----------
    if (req.method === 'POST' && url.pathname === '/cluster/scan') {
      const body = await readJsonBody(req);
      if (scanRunning) throw new HttpError(409, 'A cluster scan is already running');
      scanRunning = true;
      try {
        const trigger = ['MANUAL', 'SCHEDULED', 'STARTUP'].includes(body.trigger) ? body.trigger : 'MANUAL';
        const report = await clusterReviewer.scan({ trigger, requested_by: body.requested_by ? String(body.requested_by) : null });
        const sha = store.saveClusterReport(report);
        console.log(`[ENGINE] Cluster review ${report.status} (${trigger}) scan=${report.scan_id} `
          + `pass=${report.summary.pass} fail=${report.summary.fail} warn=${report.summary.warn} psa_ok=${report.summary.psa_compliant}`
          + (report.error ? ` error=${report.error}` : ''));
        return sendJson(res, 200, clusterSummary(report, sha));
      } finally {
        scanRunning = false;
      }
    }

    // ---------- A.8.7: σάρωση images για malware ----------
    // { images: ["workstation-profile:developer", ...], force?: bool, trigger?, requested_by? }. Σαρώνονται μόνο όσα
    // δεν έχουν πρόσφατο αποτέλεσμα του ίδιου digest (εκτός αν force). Διαρκεί λεπτά: ο καλών χρειάζεται μεγάλο timeout.
    if (req.method === 'POST' && url.pathname === '/images/scan') {
      const body = await readJsonBody(req);
      if (!Array.isArray(body.images) || body.images.length === 0 || body.images.some((i) => typeof i !== 'string' || !i.trim())) {
        throw new HttpError(400, 'Field "images" must be a non-empty array of image references');
      }
      const trigger = ['MANUAL', 'SCHEDULED', 'DEPLOY'].includes(body.trigger) ? body.trigger : 'MANUAL';
      const { scan, skipped } = await imagesToScan(scanner, store, body.images, { rescanHours, force: body.force === true });
      if (scan.length === 0) return sendJson(res, 200, { scan_id: null, skipped });
      let report;
      try {
        report = await scanner.scanImages(scan, { trigger, requested_by: body.requested_by ? String(body.requested_by) : null });
      } catch (err) {
        if (err instanceof ScanBusyError) throw new HttpError(409, err.message);
        throw err;
      }
      const sha = store.saveImageScan(report);
      console.log(`[ENGINE] Malware scan ${report.status} (${trigger}) scan=${report.scan_id} clean=${report.summary.clean} `
        + `infected=${report.summary.infected} error=${report.summary.error}${report.error ? ` error=${report.error}` : ''}`);
      return sendJson(res, 200, {
        scan_id: report.scan_id,
        report_sha256: sha,
        status: report.status,
        ...(report.error ? { error: report.error } : {}),
        summary: report.summary,
        images: report.images.map((r) => ({ image: r.image, digest: r.digest, status: r.status, ...(r.reason ? { reason: r.reason } : {}) })),
        skipped,
      });
    }

    const imageScanMatch = url.pathname.match(/^\/images\/scans\/([^/]+)$/);
    if (req.method === 'GET' && imageScanMatch) {
      const data = store.readImageScan(imageScanMatch[1]);
      if (!data) throw new HttpError(404, 'Malware scan report not found');
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': data.length, 'Cache-Control': 'no-store' });
      return res.end(data);
    }

    if (req.method === 'GET' && url.pathname === '/cluster/latest') {
      const latest = store.latestClusterReport();
      return sendJson(res, 200, latest ? clusterSummary(latest.report, latest.sha256) : { scan_id: null });
    }

    const clusterMatch = url.pathname.match(/^\/cluster\/reports\/([^/]+)$/);
    if (req.method === 'GET' && clusterMatch) {
      const data = store.readClusterReport(clusterMatch[1]);
      if (!data) throw new HttpError(404, 'Cluster report not found');
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': data.length, 'Cache-Control': 'no-store' });
      return res.end(data);
    }

    const reportMatch = url.pathname.match(/^\/reports\/([^/]+)$/);
    if (req.method === 'GET' && reportMatch) {
      const data = store.readReport(reportMatch[1]);
      if (!data) throw new HttpError(404, 'Report not found');
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': data.length, 'Cache-Control': 'no-store' });
      return res.end(data);
    }

    throw new HttpError(404, 'Not found');
  }

  return http.createServer((req, res) => {
    handle(req, res).catch((err) => {
      if (err instanceof HttpError) return sendJson(res, err.status, { error: err.message });
      console.error('[ENGINE][ERROR]', req.method, req.url, err);
      return sendJson(res, 500, { error: 'Internal error' });
    });
  });
}

if (require.main === module) {
  let config;
  try {
    config = loadConfig();
  } catch (err) {
    console.error(`[ENGINE][CRITICAL] ${err.message}`);
    process.exit(1);
  }
  createServer(config).listen(config.port, config.host, () => {
    console.log(`[ENGINE] Compliance Engine ${ENGINE_VERSION} (ruleset ${RULESET_VERSION}) on http://${config.host}:${config.port} — data: ${config.dataDir}`);
  });
}

module.exports = { createServer };
