using System.IO;

namespace FileAnomalyScanner.Models
{
    public class FileScanItem
    {
        public string RelativePath { get; set; } = string.Empty;
        public string FileName { get; set; } = string.Empty;
        public long SizeBytes { get; set; }

        /// <summary>Opens a fresh, seekable read stream over the file. The content is never held in memory as a whole.</summary>
        public Func<Stream> OpenRead { get; set; } = () => Stream.Null;
    }
}
