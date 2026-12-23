/**
 * API communication service for ASP.NET Core File Anomaly Scanner.
 */

const API_UPLOAD = '/api/upload';
const API_SETTINGS = '/api/settings';

/**
 * Checks the health status of the backend API.
 * @returns {Promise<boolean>}
 */
export async function checkBackendHealth() {
  try {
    const res = await fetch(`${API_UPLOAD}/health`, { method: 'GET' });
    return res.ok;
  } catch (err) {
    return false;
  }
}

/**
 * Fetches active signatures and heuristics from the backend.
 * @returns {Promise<any>}
 */
export async function fetchSignatures() {
  try {
    const res = await fetch(`${API_UPLOAD}/signatures`);
    if (res.ok) {
      return await res.json();
    }
  } catch (e) {
    console.error('Failed to load backend signatures', e);
  }
  return null;
}

/**
 * Fetches current threat intelligence configuration (VirusTotal & Safe Browsing).
 * @returns {Promise<any>}
 */
export async function fetchSecuritySettings() {
  try {
    const res = await fetch(API_SETTINGS, { method: 'GET' });
    if (res.ok) {
      return await res.json();
    }
  } catch (err) {
    console.error('Failed to load security settings', err);
  }
  return null;
}

/**
 * Updates threat intelligence configuration.
 * @param {object} payload
 * @returns {Promise<any>}
 */
export async function updateSecuritySettings(payload) {
  const res = await fetch(API_SETTINGS, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload)
  });

  if (!res.ok) {
    const err = await res.text();
    throw new Error(err || `Failed to update settings (HTTP ${res.status})`);
  }
  return await res.json();
}

/**
 * Tests connection to VirusTotal API.
 * @param {string|null} apiKey
 * @returns {Promise<any>}
 */
export async function testVirusTotalKey(apiKey = null) {
  const res = await fetch(`${API_SETTINGS}/test-virustotal`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ apiKey: apiKey || null })
  });
  return await res.json();
}

/**
 * Tests connection to Google Safe Browsing API.
 * @param {string|null} apiKey
 * @returns {Promise<any>}
 */
export async function testSafeBrowsingKey(apiKey = null) {
  const res = await fetch(`${API_SETTINGS}/test-safebrowsing`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ apiKey: apiKey || null })
  });
  return await res.json();
}

// Batches are limited by size as well as count, so a folder of large files never builds an oversized request
const MAX_BATCH_FILES = 100;
const MAX_BATCH_BYTES = 32 * 1024 * 1024;
const MAX_FILE_BYTES = 2 * 1024 * 1024 * 1024; // Keep below DesktopHost.MaxScanRequestBytes
const PARALLEL_REQUESTS = 3;

function createBatches(fileItems) {
  const batches = [];
  let current = [];
  let currentBytes = 0;

  for (const item of fileItems) {
    const isFull = current.length >= MAX_BATCH_FILES || currentBytes + item.file.size > MAX_BATCH_BYTES;
    if (current.length > 0 && isFull) {
      batches.push(current);
      current = [];
      currentBytes = 0;
    }
    current.push(item);
    currentBytes += item.file.size;
  }
  if (current.length > 0) batches.push(current);
  return batches;
}

async function postBatch(items, totalFiles, signal) {
  const formData = new FormData();
  formData.append('totalFiles', String(totalFiles));
  for (const item of items) {
    formData.append('files', item.file, item.file.name);
    formData.append('paths', item.relativePath);
  }

  const response = await fetch(`${API_UPLOAD}/scan`, { method: 'POST', body: formData, signal });
  if (!response.ok) {
    const errText = await response.text();
    let message = `Server error HTTP ${response.status}`;
    try {
      message = JSON.parse(errText).errorMessage || message;
    } catch {
      if (errText) message = errText;
    }
    throw new Error(message);
  }
  return await response.json();
}

function skippedResult(item, reason) {
  return {
    anomalies: [],
    files: [{
      fileName: item.file.name,
      filePath: item.relativePath,
      sizeBytes: item.file.size,
      status: 'Not Scanned',
      skippedReason: reason,
      anomalyCount: 0
    }],
    consoleLogs: [`[SKIPPED] [WARN] '${item.relativePath}' was not scanned: ${reason}`]
  };
}

/**
 * Scans a batch. If it fails, the batch is halved until the file causing the failure is isolated,
 * so one locked or deleted file does not cost the results of all the others.
 */
async function scanBatch(items, totalFiles, signal) {
  if (items.length === 1 && items[0].file.size > MAX_FILE_BYTES) {
    return [skippedResult(items[0], 'larger than the 2 GB limit per file.')];
  }

  try {
    return [await postBatch(items, totalFiles, signal)];
  } catch (err) {
    if (signal?.aborted) throw err;
    if (!(await checkBackendHealth())) {
      throw new Error('The scan engine stopped responding.');
    }
    if (items.length === 1) {
      return [skippedResult(items[0], 'the file could not be read (locked, moved or changed).')];
    }
    const middle = Math.ceil(items.length / 2);
    const firstHalf = await scanBatch(items.slice(0, middle), totalFiles, signal);
    const secondHalf = await scanBatch(items.slice(middle), totalFiles, signal);
    return [...firstHalf, ...secondHalf];
  }
}

function buildReport(resultsByBatch, startedAt) {
  const results = resultsByBatch.filter(Boolean).flat();
  const anomalies = results.flatMap((r) => r.anomalies || []);
  const files = results.flatMap((r) => r.files || []);
  const countSeverity = (severity) => anomalies.filter((a) => a.severity === severity).length;
  const sumSummary = (key) => results.reduce((total, r) => total + (r.summary?.[key] || 0), 0);

  return {
    success: true,
    summary: {
      totalFilesScanned: sumSummary('totalFilesScanned'),
      totalBytesScanned: sumSummary('totalBytesScanned'),
      skippedFilesCount: files.filter((f) => f.skippedReason).length,
      totalAnomaliesFound: anomalies.length,
      criticalCount: countSeverity(4),
      highCount: countSeverity(3),
      mediumCount: countSeverity(2),
      lowCount: countSeverity(1),
      infoCount: countSeverity(0),
      virusTotalFlaggedCount: sumSummary('virusTotalFlaggedCount'),
      safeBrowsingThreatCount: sumSummary('safeBrowsingThreatCount'),
      novelZeroDayThreatCount: sumSummary('novelZeroDayThreatCount'),
      durationMs: Math.round(performance.now() - startedAt),
      scanCompletedAt: new Date().toISOString()
    },
    anomalies,
    files
  };
}

// Every batch repeats these lines; the UI logs one start and one final summary itself
const isBatchBoilerplate = (line) => /\[(INITIALIZE|THREAT INTEL|REPORT)\]/.test(line);

/**
 * Uploads files with their relative paths to the backend and scans several batches at the same time.
 *
 * @param {Array<{ file: File, relativePath: string }>} fileItems
 * @param {object} options
 * @param {AbortSignal} [options.signal] Cancels the scan; results so far are still returned
 * @param {(progress: { processedFiles: number, totalFiles: number, logs: string[], getReport: () => any }) => void} [options.onProgress]
 * @returns {Promise<any>} Report, with `cancelled` or `error` set when the scan ended early
 */
export async function uploadAndScanFiles(fileItems, { signal, onProgress } = {}) {
  if (!fileItems || fileItems.length === 0) {
    throw new Error('No files provided for scanning.');
  }

  const startedAt = performance.now();
  const batches = createBatches(fileItems);
  const resultsByBatch = new Array(batches.length); // Indexed by batch, so results keep the folder order
  let nextBatch = 0;
  let processedFiles = 0;
  let failure = null;

  const worker = async () => {
    while (nextBatch < batches.length && !failure && !signal?.aborted) {
      const index = nextBatch++;
      try {
        const results = await scanBatch(batches[index], fileItems.length, signal);
        const logs = results.flatMap((r) => r.consoleLogs || []).filter((line) => !isBatchBoilerplate(line));
        for (const result of results) delete result.consoleLogs; // Already handed to the console
        resultsByBatch[index] = results;
        processedFiles += batches[index].length;
        onProgress?.({
          processedFiles,
          totalFiles: fileItems.length,
          logs,
          getReport: () => buildReport(resultsByBatch, startedAt)
        });
      } catch (err) {
        if (!signal?.aborted) failure = failure || err;
      }
    }
  };
  await Promise.all(Array.from({ length: PARALLEL_REQUESTS }, worker));

  const report = buildReport(resultsByBatch, startedAt);
  if (signal?.aborted) report.cancelled = true;
  if (failure) report.error = failure.message;
  return report;
}

/**
 * Submits a physical binary file to VirusTotal API for multi-engine cloud analysis.
 * @param {File} file
 * @returns {Promise<any>}
 */
export async function submitFileToVirusTotal(file) {
  const formData = new FormData();
  formData.append('file', file, file.name);

  const res = await fetch(`${API_UPLOAD}/submit-virustotal`, {
    method: 'POST',
    body: formData
  });

  if (!res.ok) {
    const errText = await res.text();
    let msg = `Submission failed (HTTP ${res.status})`;
    try {
      const parsed = JSON.parse(errText);
      if (parsed.message) msg = parsed.message;
    } catch {
      if (errText) msg = errText;
    }
    throw new Error(msg);
  }

  return await res.json();
}

const API_SANDBOX = '/api/sandbox';

/**
 * Checks if Cloud Sandbox Behavioral Telemetry engine is configured.
 * @returns {Promise<{ available: boolean, type: string, provider: string, configured: boolean, message: string }>}
 */
export async function checkCloudSandboxStatus() {
  try {
    const res = await fetch(`${API_SANDBOX}/status`);
    if (res.ok) {
      return await res.json();
    }
  } catch (err) {
    console.error('Failed to query cloud sandbox status', err);
  }
  return { available: false, configured: false, message: 'Backend unreachable.' };
}

/**
 * Retrieves cloud behavioral hypervisor telemetry summary from VirusTotal v3.
 * @param {string} sha256 SHA-256 hash of the target payload
 * @returns {Promise<any>} CloudSandboxReportDto
 */
export async function fetchCloudBehavior(sha256) {
  if (!sha256) {
    throw new Error('SHA-256 hash is required to retrieve behavioral telemetry.');
  }

  const res = await fetch(`${API_SANDBOX}/behavior/${encodeURIComponent(sha256)}`);
  const data = await res.json();
  if (!res.ok) {
    throw new Error(data.message || `Failed to fetch behavioral telemetry (HTTP ${res.status})`);
  }
  return data;
}

/**
 * Executes 1-click DOD multi-pass cryptographic file shredding and permanent eradication.
 * Overwrites with cryptographically secure random bytes, zero-fills, truncates, sanitizes MFT metadata, and deletes.
 * @param {string} filePath Host filesystem path
 * @param {string|null} sha256 Optional expected SHA-256 hash for verification
 * @returns {Promise<{ success: boolean, remediatedPath: string, timestamp: string, shredMethod: string, bytesOverwritten: number, message: string }>}
 */
export async function eradicateFile(filePath, sha256 = null) {
  if (!filePath) {
    throw new Error('Host file path is required to eradicate file from disk.');
  }

  const res = await fetch(`${API_SANDBOX}/remediate`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ filePath, sha256 })
  });

  const data = await res.json();
  if (!res.ok) {
    throw new Error(data.errorMessage || data.message || `File eradication failed (HTTP ${res.status})`);
  }
  return data;
}

/**
 * Polls ongoing analysis status for a previously uploaded zero-day sample.
 * @param {string} analysisId VirusTotal analysis ID
 * @returns {Promise<any>} AnalysisStatusDto
 */
export async function pollAnalysisStatus(analysisId) {
  if (!analysisId) {
    throw new Error('Analysis ID is required.');
  }

  const res = await fetch(`${API_SANDBOX}/analysis/${encodeURIComponent(analysisId)}`);
  const data = await res.json();
  if (!res.ok) {
    throw new Error(data.message || `Failed to query analysis status (HTTP ${res.status})`);
  }
  return data;
}


