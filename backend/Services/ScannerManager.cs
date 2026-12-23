using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using FileAnomalyScanner.Exceptions;
using FileAnomalyScanner.Interfaces;
using FileAnomalyScanner.Models;

namespace FileAnomalyScanner.Services
{
    public class ScannerManager : IScannerManager
    {
        private const int MaxConcurrentLookups = 4;

        private static readonly HashSet<string> HighRiskExtensions = new(StringComparer.OrdinalIgnoreCase)
        {
            ".exe", ".dll", ".scr", ".ps1", ".bat", ".vbs", ".cmd", ".jar"
        };

        private readonly IMagicByteValidator _magicByteValidator;
        private readonly IEntropyCalculator _entropyCalculator;
        private readonly IArchiveExtractorService _archiveExtractor;
        private readonly ISuspiciousSignatureManager _signatureManager;
        private readonly IStreamingFileInspector _streamingInspector;
        private readonly IPowerShellAstScanner _powerShellAstScanner;
        private readonly IReportGenerator _reportGenerator;
        private readonly IVirusTotalService _virusTotalService;
        private readonly ISafeBrowsingService _safeBrowsingService;
        private readonly ISecuritySettingsService _settingsService;

        public ScannerManager(
            IMagicByteValidator magicByteValidator,
            IEntropyCalculator entropyCalculator,
            IArchiveExtractorService archiveExtractor,
            ISuspiciousSignatureManager signatureManager,
            IStreamingFileInspector streamingInspector,
            IPowerShellAstScanner powerShellAstScanner,
            IReportGenerator reportGenerator,
            IVirusTotalService virusTotalService,
            ISafeBrowsingService safeBrowsingService,
            ISecuritySettingsService settingsService)
        {
            _magicByteValidator = magicByteValidator;
            _entropyCalculator = entropyCalculator;
            _archiveExtractor = archiveExtractor;
            _signatureManager = signatureManager;
            _streamingInspector = streamingInspector;
            _powerShellAstScanner = powerShellAstScanner;
            _reportGenerator = reportGenerator;
            _virusTotalService = virusTotalService;
            _safeBrowsingService = safeBrowsingService;
            _settingsService = settingsService;
        }

        public async Task<ScanReportDto> ScanBatchAsync(IReadOnlyList<FileScanItem> items, int totalFilesInScan, CancellationToken cancellationToken = default)
        {
            var stopwatch = Stopwatch.StartNew();
            var consoleLogs = new List<string>();

            var settings = _settingsService.GetSettings();
            bool vtActive = _virusTotalService.IsEnabledAndConfigured();
            bool sbActive = _safeBrowsingService.IsEnabledAndConfigured() && settings.CheckEmbeddedUrlsWithSafeBrowsing;

            Log(consoleLogs, "INITIALIZE", "ScannerManager pipeline initialized. Ready to process batch.");
            Log(consoleLogs, "THREAT INTEL", vtActive
                ? $"VirusTotal v3 API active (Max batch lookups: {settings.MaxVirusTotalLookupsPerBatch})."
                : "VirusTotal unconfigured or disabled. SHA-256 hashes generated with 1-click lookup links.");
            Log(consoleLogs, "THREAT INTEL", sbActive
                ? "Google Safe Browsing v4 active. Script and document URLs will be verified against Google threat database."
                : "Google Safe Browsing unconfigured or disabled. URL threats will not be verified remotely.");

            var scans = items.Select(item => new FileScan(item)).ToList();

            // Phase 1: local analysis is CPU-bound, so files are processed in parallel. One core stays free for the UI.
            var parallelOptions = new ParallelOptions
            {
                MaxDegreeOfParallelism = Math.Max(1, Environment.ProcessorCount - 1),
                CancellationToken = cancellationToken
            };
            await Parallel.ForEachAsync(scans, parallelOptions, async (scan, token) =>
                await RunGuardedAsync(scan, () => InspectLocallyAsync(scan, sbActive, token)));

            // Phase 2: network lookups for the whole batch at once
            var analysed = scans.Where(s => !s.Failed).ToList();
            await Task.WhenAll(
                QueryVirusTotalAsync(analysed, vtActive, settings.MaxVirusTotalLookupsPerBatch, totalFilesInScan, cancellationToken),
                sbActive ? QuerySafeBrowsingAsync(analysed, cancellationToken) : Task.CompletedTask);

            // Phase 3: verdicts, merged in the original file order
            foreach (var scan in analysed)
            {
                await RunGuardedAsync(scan, () =>
                {
                    ApplyThreatIntel(scan);
                    FinalizeVerdict(scan);
                    return Task.CompletedTask;
                });
            }

            foreach (var scan in scans)
            {
                consoleLogs.AddRange(scan.Logs);
            }

            return _reportGenerator.GenerateReport(
                scans.SelectMany(s => s.Anomalies).ToList(),
                consoleLogs,
                scans.Count,
                items.Sum(i => i.SizeBytes),
                stopwatch.Elapsed.TotalMilliseconds,
                scans.Where(s => s.Metadata != null).Select(s => s.Metadata!).ToList());
        }

        private async Task InspectLocallyAsync(FileScan scan, bool extractUrls, CancellationToken cancellationToken)
        {
            // 1. Single streaming pass: hash, scan.Entropy, leading bytes and embedded PE stub search
            StreamingScanResult streamingResult;
            using (var stream = scan.Item.OpenRead())
            {
                streamingResult = await _streamingInspector.InspectStreamAsync(stream, cancellationToken);
            }
            scan.Sha256 = streamingResult.Sha256;
            scan.Entropy = streamingResult.OverallEntropy;
            scan.PeakBlockEntropy = streamingResult.PeakBlockEntropy;

            scan.ProxyHash = DemoTelemetryProxy.GetProxyHash(scan.Item.FileName, scan.DisplayPath);
            if (!string.IsNullOrWhiteSpace(scan.ProxyHash))
            {
                _virusTotalService.RegisterProxyMapping(scan.Sha256, scan.ProxyHash);
                Log(scan.Logs, "DEMO-PROXY", $"Mapped demo file '{scan.DisplayPath}' (physical SHA-256: {scan.Sha256[..Math.Min(12, scan.Sha256.Length)]}...) to public telemetry hash: {scan.ProxyHash[..12]}...");
            }

            Log(scan.Logs, "INSPECT", $"{scan.DisplayPath} ({scan.Item.SizeBytes} bytes | SHA256: {scan.Sha256[..Math.Min(12, scan.Sha256.Length)]}... | Entropy: {scan.Entropy:F2}/8.00 | Peak: {scan.PeakBlockEntropy:F2})...");

            // 2. Validate Magic Bytes vs File Extension (using captured header buffer)
            var (isMagicMatch, magicType, magicDetails) = _magicByteValidator.Validate(scan.Item.FileName, streamingResult.HeaderBytes);
            scan.DetectedType = magicType;
            bool headerRecognised = isMagicMatch && magicType != MagicByteValidator.UnknownType;

            // Assess overall entropy
            var (isEntropyAnomalous, entropySeverity, entropyDesc) = _entropyCalculator.AssessEntropy(scan.Item.FileName, scan.Entropy);
            if (isEntropyAnomalous)
            {
                Log(scan.Logs, "WARN", $"Entropy flag on '{scan.DisplayPath}': {scan.Entropy:F2}/8.00 - {entropyDesc}");
                scan.Anomalies.Add(new FileAnomalyRecord
                {
                    FilePath = scan.DisplayPath,
                    FileName = scan.Item.FileName,
                    FileSizeBytes = scan.Item.SizeBytes,
                    Category = "Entropy Anomaly",
                    Title = "Unexpected Entropy Rating",
                    Details = entropyDesc,
                    Severity = entropySeverity,
                    Entropy = scan.Entropy,
                    ClaimedExtension = scan.Extension,
                    Sha256Hash = scan.Sha256,
                    TelemetryLookupHash = scan.ProxyHash
                });
            }

            // Sliding window packed/encrypted section alert
            if (streamingResult.HasSuspiciousHighEntropySection && !CompressedFormats.ExpectsHighEntropy(scan.Extension, headerRecognised))
            {
                Log(scan.Logs, "WARN", $"Sliding window entropy alert on '{scan.DisplayPath}': Peak {scan.PeakBlockEntropy:F2}/8.00 in 64KB chunk buffer.");
                scan.Anomalies.Add(new FileAnomalyRecord
                {
                    FilePath = scan.DisplayPath,
                    FileName = scan.Item.FileName,
                    FileSizeBytes = scan.Item.SizeBytes,
                    Category = "Sliding Window Entropy Anomaly",
                    Title = "Packed / Encrypted Section Detected",
                    Details = $"Detected concentrated high-entropy block (Peak: {scan.PeakBlockEntropy:F2}/8.00) in 64KB buffer window. Common indicator of packed crypters or encrypted binary overlays.",
                    Severity = AnomalySeverity.High,
                    Entropy = scan.Entropy,
                    ClaimedExtension = scan.Extension,
                    Sha256Hash = scan.Sha256,
                    TelemetryLookupHash = scan.ProxyHash
                });
            }

            if (!isMagicMatch)
            {
                var severity = scan.DetectedType.Contains("PE Executable") || scan.DetectedType.Contains("ELF Binary")
                    ? AnomalySeverity.Critical
                    : AnomalySeverity.High;

                Log(scan.Logs, "ALERT", $"Magic byte mismatch on '{scan.DisplayPath}': Declared '{scan.Extension}' vs Detected '{scan.DetectedType}'");

                scan.Anomalies.Add(new FileAnomalyRecord
                {
                    FilePath = scan.DisplayPath,
                    FileName = scan.Item.FileName,
                    FileSizeBytes = scan.Item.SizeBytes,
                    Category = "Header / Extension Mismatch",
                    Title = "Spoofed File Extension / Masqueraded Header",
                    Details = magicDetails,
                    Severity = severity,
                    Entropy = scan.Entropy,
                    ClaimedExtension = scan.Extension,
                    DetectedType = scan.DetectedType,
                    IsMagicByteMismatch = true,
                    Sha256Hash = scan.Sha256,
                    TelemetryLookupHash = scan.ProxyHash
                });
            }

            // 3. Scan for Suspicious Heuristic Signatures (RTLO, double extension, polyglot stubs, webshells)
            var signatureAnomalies = _signatureManager.ScanForSignatures(scan.DisplayPath, scan.Item.FileName, streamingResult.HeaderBytes, scan.Item.SizeBytes, streamingResult.DosStubOffset, scan.Entropy);
            foreach (var sigAnomaly in signatureAnomalies)
            {
                sigAnomaly.Sha256Hash = scan.Sha256;
                sigAnomaly.TelemetryLookupHash = scan.ProxyHash;
                Log(scan.Logs, "ALERT", $"Signature anomaly on '{scan.DisplayPath}': {sigAnomaly.Title}");
                scan.Anomalies.Add(sigAnomaly);
            }

            // 4. Abstract Syntax Tree (AST) PowerShell Obfuscation Inspection
            if (_powerShellAstScanner.IsPowerShellTarget(scan.Item.FileName, streamingResult.TextSnippet))
            {
                var astAnomalies = _powerShellAstScanner.AnalyzeScript(scan.DisplayPath, scan.Item.FileName, streamingResult.TextSnippet);
                foreach (var astAnomaly in astAnomalies)
                {
                    astAnomaly.Sha256Hash = scan.Sha256;
                    astAnomaly.Entropy = scan.Entropy;
                    astAnomaly.ClaimedExtension = scan.Extension;
                    astAnomaly.TelemetryLookupHash = scan.ProxyHash;
                    Log(scan.Logs, "AST", $"[AST-SECURITY] {astAnomaly.Title} on '{scan.DisplayPath}'");
                    scan.Anomalies.Add(astAnomaly);
                }
            }

            // 5. Container / Archive Inspection
            if (_archiveExtractor.IsSupportedArchive(scan.Item.FileName, streamingResult.HeaderBytes))
            {
                Log(scan.Logs, "ARCHIVE", $"Deep inspecting archive container: {scan.DisplayPath}");
                using var archiveStream = scan.Item.OpenRead();
                var archiveAnomalies = _archiveExtractor.InspectArchive(scan.DisplayPath, scan.Item.FileName, archiveStream);
                foreach (var archAnomaly in archiveAnomalies)
                {
                    archAnomaly.Sha256Hash = scan.Sha256;
                    archAnomaly.TelemetryLookupHash = scan.ProxyHash;
                    Log(scan.Logs, "ALERT", $"Archive hazard in '{scan.DisplayPath}': {archAnomaly.Title} ({archAnomaly.Details})");
                    scan.Anomalies.Add(archAnomaly);
                }
            }

            if (extractUrls)
            {
                scan.Urls = _safeBrowsingService.ExtractUrlsFromContent(streamingResult.HeaderBytes);
            }
        }

        /// <summary>
        /// Looks up the most suspicious files first. Files without findings are only looked up when the whole scan fits the lookup limit.
        /// </summary>
        private async Task QueryVirusTotalAsync(List<FileScan> scans, bool vtActive, int maxLookups, int totalFilesInScan, CancellationToken cancellationToken)
        {
            if (!vtActive)
            {
                foreach (var scan in scans)
                {
                    scan.VirusTotal = new VirusTotalReport
                    {
                        Sha256 = scan.LookupHash,
                        Status = "NotConfigured",
                        Permalink = $"https://www.virustotal.com/gui/file/{scan.LookupHash}",
                        ErrorMessage = "VirusTotal API key not configured."
                    };
                }
                return;
            }

            bool scanFitsLimit = totalFilesInScan <= maxLookups;
            var candidates = scans
                .Where(s => scanFitsLimit || s.Anomalies.Count > 0 || HighRiskExtensions.Contains(s.Extension))
                .OrderByDescending(s => s.Anomalies.Count == 0 ? -1 : (int)s.Anomalies.Max(a => a.Severity))
                .GroupBy(s => s.LookupHash) // Identical files share one lookup
                .Take(maxLookups);

            var options = new ParallelOptions { MaxDegreeOfParallelism = MaxConcurrentLookups, CancellationToken = cancellationToken };
            await Parallel.ForEachAsync(candidates, options, async (group, token) =>
            {
                var report = await _virusTotalService.LookupFileHashAsync(group.Key, token);
                foreach (var scan in group)
                {
                    scan.VirusTotal = report;
                    Log(scan.Logs, "VIRUSTOTAL", $"Queried VirusTotal v3 for hash {Shorten(group.Key)}...");
                }
            });
        }

        /// <summary>
        /// Checks the URLs of all files together instead of sending one request per file.
        /// </summary>
        private async Task QuerySafeBrowsingAsync(List<FileScan> scans, CancellationToken cancellationToken)
        {
            var withUrls = scans.Where(s => s.Urls.Count > 0).ToList();
            if (withUrls.Count == 0) return;

            var batch = await _safeBrowsingService.CheckUrlsAsync(withUrls.SelectMany(s => s.Urls), cancellationToken);
            var matchesByUrl = batch.Matches.ToLookup(m => m.Url, StringComparer.OrdinalIgnoreCase);

            foreach (var scan in withUrls)
            {
                scan.SafeBrowsing = new SafeBrowsingReport
                {
                    // Unverified URLs must not be shown as checked and clean
                    UrlsChecked = batch.ErrorMessage == null ? scan.Urls : new List<string>(),
                    Matches = scan.Urls.SelectMany(url => matchesByUrl[url]).ToList(),
                    ErrorMessage = batch.ErrorMessage
                };
            }
        }

        private static void ApplyThreatIntel(FileScan scan)
        {
            if (scan.VirusTotal != null)
            {
                if (scan.VirusTotal.MaliciousCount > 0 || scan.VirusTotal.SuspiciousCount > 0)
                {
                    var severity = scan.VirusTotal.MaliciousCount >= 3 ? AnomalySeverity.Critical : AnomalySeverity.High;
                    var topVendors = scan.VirusTotal.VendorDetections.Take(4).Select(kv => $"{kv.Key}: {kv.Value}");
                    var vendorSummary = string.Join("; ", topVendors);
                    var threatName = !string.IsNullOrWhiteSpace(scan.VirusTotal.SuggestedThreatLabel) ? scan.VirusTotal.SuggestedThreatLabel : "Malicious Payload";

                    Log(scan.Logs, "MALWARE", $"[CRITICAL] VirusTotal flagged '{scan.DisplayPath}': {scan.VirusTotal.MaliciousCount}/{scan.VirusTotal.TotalEngines} AV engines detected threat ({threatName})");

                    scan.Anomalies.Add(new FileAnomalyRecord
                    {
                        FilePath = scan.DisplayPath,
                        FileName = scan.Item.FileName,
                        FileSizeBytes = scan.Item.SizeBytes,
                        Category = "Antivirus Detection (VirusTotal)",
                        Title = $"Flagged by {scan.VirusTotal.MaliciousCount}/{scan.VirusTotal.TotalEngines} Antivirus Engines",
                        Details = $"Threat label: {threatName}. Detections include: {vendorSummary}. Community reputation score: {scan.VirusTotal.Reputation}.",
                        Severity = severity,
                        Entropy = scan.Entropy,
                        ClaimedExtension = scan.Extension,
                        DetectedType = scan.DetectedType,
                        Sha256Hash = scan.Sha256,
                        TelemetryLookupHash = scan.ProxyHash,
                        VirusTotalResult = scan.VirusTotal
                    });
                }
                else if (scan.VirusTotal.Status == "Clean")
                {
                    Log(scan.Logs, "VIRUSTOTAL", $"[CLEAN] '{scan.DisplayPath}' verified clean on VirusTotal (0/{scan.VirusTotal.TotalEngines} detections).");
                }
                else if (scan.VirusTotal.Status == "NotFound")
                {
                    Log(scan.Logs, "VIRUSTOTAL", $"'{scan.DisplayPath}' not found in VirusTotal database (novel or unsubmitted file).");
                }
                else if (scan.VirusTotal.Status == "RateLimited")
                {
                    Log(scan.Logs, "VIRUSTOTAL", $"[WARN] VirusTotal rate limit reached. Manual lookup link available in report.");
                }
            }

            if (scan.SafeBrowsing == null) return;

            if (scan.SafeBrowsing.ErrorMessage != null)
            {
                Log(scan.Logs, "SAFEBROWSING", $"[WARN] URLs in '{scan.DisplayPath}' could not be checked: {scan.SafeBrowsing.ErrorMessage}");
            }

            foreach (var match in scan.SafeBrowsing.Matches)
            {
                Log(scan.Logs, "ALERT", $"[CRITICAL] Google Safe Browsing flagged URL in '{scan.DisplayPath}': {match.Url} (Threat: {match.ThreatType})");
                scan.Anomalies.Add(new FileAnomalyRecord
                {
                    FilePath = scan.DisplayPath,
                    FileName = scan.Item.FileName,
                    FileSizeBytes = scan.Item.SizeBytes,
                    Category = "Malicious URL (Google Safe Browsing)",
                    Title = $"Blacklisted {match.ThreatType} Link Detected",
                    Details = $"URL '{match.Url}' is blacklisted by Google Safe Browsing as {match.ThreatType} ({match.PlatformType}). Potential C2 server or phishing drop site.",
                    Severity = AnomalySeverity.Critical,
                    Entropy = scan.Entropy,
                    ClaimedExtension = scan.Extension,
                    Sha256Hash = scan.Sha256,
                    TelemetryLookupHash = scan.ProxyHash,
                    SafeBrowsingMatch = match
                });
            }
        }

        private static void FinalizeVerdict(FileScan scan)
        {
            // Composite Local Risk Score & Zero-Day Threat Arbiter
            int localRiskScore = 0;
            if (scan.Anomalies.Any(a => a.IsMagicByteMismatch)) localRiskScore += 40;
            if (scan.Anomalies.Any(a => a.Category.Contains("RTLO", StringComparison.OrdinalIgnoreCase) || a.Category.Contains("Double Extension", StringComparison.OrdinalIgnoreCase))) localRiskScore += 35;
            if (scan.Anomalies.Any(a => a.Category.Contains("AST", StringComparison.OrdinalIgnoreCase))) localRiskScore += 35;
            if (scan.Anomalies.Any(a => a.Category.Contains("Webshell", StringComparison.OrdinalIgnoreCase) || a.Category.Contains("Polyglot", StringComparison.OrdinalIgnoreCase))) localRiskScore += 35;
            if (scan.Anomalies.Any(a => a.Category.Contains("Entropy", StringComparison.OrdinalIgnoreCase))) localRiskScore += 25;
            if (scan.Anomalies.Any(a => a.Category.Contains("Archive", StringComparison.OrdinalIgnoreCase))) localRiskScore += 30;
            if (scan.Anomalies.Any(a => a.Category.Contains("Safe Browsing", StringComparison.OrdinalIgnoreCase))) localRiskScore += 50;
            localRiskScore = Math.Min(100, localRiskScore);

            bool isZeroDaySuspicion = false;
            if (scan.VirusTotal?.Status == "NotFound" && (localRiskScore >= 35 || scan.Anomalies.Any(a => a.Severity == AnomalySeverity.Critical)))
            {
                isZeroDaySuspicion = true;
                Log(scan.Logs, "ZERO-DAY", $"[ALERT] '{scan.DisplayPath}' is not listed on VirusTotal (NotFound) but scored {localRiskScore}/100 local risk score. Flagged as Zero-Day Suspicion.");
            }

            // Determine overall file status
            string fileStatus = "Clean";
            AnomalySeverity highestSev = AnomalySeverity.Info;

            if (isZeroDaySuspicion)
            {
                fileStatus = "Novel Zero-Day Threat Suspicion";
                highestSev = AnomalySeverity.Critical;
            }
            else if (scan.Anomalies.Any(a => a.Severity == AnomalySeverity.Critical))
            {
                fileStatus = "Malicious / Critical";
                highestSev = AnomalySeverity.Critical;
            }
            else if (scan.Anomalies.Any(a => a.Severity == AnomalySeverity.High))
            {
                fileStatus = "High Risk";
                highestSev = AnomalySeverity.High;
            }
            else if (scan.Anomalies.Any(a => a.Severity == AnomalySeverity.Medium))
            {
                fileStatus = "Suspicious";
                highestSev = AnomalySeverity.Medium;
            }
            else if (scan.Anomalies.Count > 0)
            {
                fileStatus = "Anomalous";
                highestSev = AnomalySeverity.Low;
            }

            scan.Metadata = new FileScanMetadata
            {
                FileName = scan.Item.FileName,
                FilePath = scan.DisplayPath,
                SizeBytes = scan.Item.SizeBytes,
                Sha256 = scan.Sha256,
                TelemetryLookupHash = scan.ProxyHash,
                Entropy = scan.Entropy,
                PeakBlockEntropy = scan.PeakBlockEntropy,
                DetectedType = scan.DetectedType,
                VirusTotal = scan.VirusTotal,
                SafeBrowsing = scan.SafeBrowsing,
                AnomalyCount = scan.Anomalies.Count,
                HighestSeverity = highestSev,
                Status = fileStatus,
                LocalRiskScore = localRiskScore,
                IsNovelZeroDaySuspicion = isZeroDaySuspicion
            };

            foreach (var record in scan.Anomalies)
            {
                if (string.IsNullOrWhiteSpace(record.TelemetryLookupHash))
                {
                    record.TelemetryLookupHash = scan.ProxyHash;
                }
            }
        }

        /// <summary>
        /// Keeps one unreadable or malformed file from ending the scan: the failure is reported as a finding on that file.
        /// </summary>
        private static async Task RunGuardedAsync(FileScan scan, Func<Task> step)
        {
            try
            {
                await step();
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception ex)
            {
                scan.Failed = true;
                var structural = ex as FileAnomalyException;
                Log(scan.Logs, "ERROR", structural != null
                    ? $"Structural anomaly exception on '{scan.DisplayPath}': {ex.Message}"
                    : $"Unhandled scan error on '{scan.DisplayPath}': {ex.Message}");
                scan.Anomalies.Add(new FileAnomalyRecord
                {
                    FilePath = scan.DisplayPath,
                    FileName = scan.Item.FileName,
                    FileSizeBytes = scan.Item.SizeBytes,
                    Category = structural?.AnomalyType ?? "Processing Error",
                    Title = structural != null ? "Critical Structural Malformation" : "Scan Analysis Exception",
                    Details = ex.Message,
                    Severity = structural?.Severity ?? AnomalySeverity.Low,
                    ClaimedExtension = scan.Extension,
                    Sha256Hash = scan.Sha256,
                    TelemetryLookupHash = scan.ProxyHash
                });
            }
        }

        private static string Shorten(string hash) => hash[..Math.Min(12, hash.Length)];

        private static void Log(List<string> logs, string tag, string message)
        {
            var timestamp = DateTime.UtcNow.ToString("HH:mm:ss.fff");
            logs.Add($"[{timestamp}] [{tag}] {message}");
        }

        /// <summary>Working state of one file while it moves through the scan phases.</summary>
        private sealed class FileScan
        {
            public FileScan(FileScanItem item)
            {
                Item = item;
                DisplayPath = string.IsNullOrWhiteSpace(item.RelativePath) ? item.FileName : item.RelativePath;
                Extension = Path.GetExtension(item.FileName).ToLowerInvariant();
            }

            public FileScanItem Item { get; }
            public string DisplayPath { get; }
            public string Extension { get; }
            public List<string> Logs { get; } = new();
            public List<FileAnomalyRecord> Anomalies { get; } = new();
            public List<string> Urls { get; set; } = new();
            public string Sha256 { get; set; } = string.Empty;
            public string? ProxyHash { get; set; }
            public string LookupHash => !string.IsNullOrWhiteSpace(ProxyHash) ? ProxyHash : Sha256;
            public double Entropy { get; set; }
            public double PeakBlockEntropy { get; set; }
            public string DetectedType { get; set; } = "Unknown";
            public VirusTotalReport? VirusTotal { get; set; }
            public SafeBrowsingReport? SafeBrowsing { get; set; }
            public FileScanMetadata? Metadata { get; set; }
            public bool Failed { get; set; }
        }
    }
}
