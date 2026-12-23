using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using FileAnomalyScanner.Models;

namespace FileAnomalyScanner.Interfaces
{
    public interface IScannerManager
    {
        Task<ScanReportDto> ScanBatchAsync(IReadOnlyList<FileScanItem> items, int totalFilesInScan, CancellationToken cancellationToken = default);
    }
}
