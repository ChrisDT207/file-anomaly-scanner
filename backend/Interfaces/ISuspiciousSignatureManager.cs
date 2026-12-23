using System.Collections.Generic;
using FileAnomalyScanner.Models;

namespace FileAnomalyScanner.Interfaces
{
    public interface ISuspiciousSignatureManager
    {
        List<FileAnomalyRecord> ScanForSignatures(string relativePath, string fileName, byte[] header, long fileSize, long dosStubOffset, double entropy);

        IReadOnlyList<string> GetActiveRules();
    }
}
