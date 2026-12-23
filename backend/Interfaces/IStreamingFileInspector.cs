using System.IO;
using System.Threading;
using System.Threading.Tasks;

namespace FileAnomalyScanner.Interfaces
{
    public record StreamingScanResult(
        string Sha256,
        double OverallEntropy,
        double PeakBlockEntropy,
        byte[] HeaderBytes, // Leading bytes of the file (up to 256 KB)
        long TotalBytesRead,
        bool HasSuspiciousHighEntropySection,
        string TextSnippet,
        long DosStubOffset // Offset of the first PE DOS stub anywhere in the file, or -1
    );

    public interface IStreamingFileInspector
    {
        Task<StreamingScanResult> InspectStreamAsync(
            Stream stream, 
            CancellationToken cancellationToken = default);
    }
}
