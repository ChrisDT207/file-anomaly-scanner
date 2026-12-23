using System.IO;
using System.Collections.Generic;
using FileAnomalyScanner.Models;

namespace FileAnomalyScanner.Interfaces
{
    public interface IArchiveExtractorService
    {
        List<FileAnomalyRecord> InspectArchive(string parentPath, string fileName, Stream content);

        bool IsSupportedArchive(string fileName, byte[] header);
    }
}
