using System;
using System.Collections.Generic;

namespace FileAnomalyScanner.Services
{
    /// <summary>
    /// File formats whose content is compressed by design. High entropy is normal for these and says nothing about malware.
    /// </summary>
    public static class CompressedFormats
    {
        // Formats MagicByteValidator can recognise: the header must match before high entropy is excused
        private static readonly HashSet<string> WithKnownHeader = new(StringComparer.OrdinalIgnoreCase)
        {
            ".png", ".jpg", ".jpeg", ".jpe", ".jfif", ".gif", ".webp", ".pdf",
            ".zip", ".7z", ".gz", ".tgz", ".jar", ".war", ".apk", ".nupkg", ".epub", ".vsix", ".whl",
            ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".odt", ".ods", ".odp"
        };

        private static readonly HashSet<string> WithoutKnownHeader = new(StringComparer.OrdinalIgnoreCase)
        {
            ".mp3", ".m4a", ".aac", ".ogg", ".opus", ".flac", ".wma",
            ".mp4", ".m4v", ".mov", ".mkv", ".webm", ".wmv", ".mpg", ".mpeg",
            ".heic", ".heif", ".avif", ".jxl", ".woff", ".woff2",
            ".rar", ".bz2", ".xz", ".zst", ".br", ".lz4", ".cab"
        };

        public static bool IsCompressed(string extension) =>
            WithKnownHeader.Contains(extension) || WithoutKnownHeader.Contains(extension);

        /// <param name="headerMatchesExtension">True when the file's magic bytes were recognised and fit its extension.</param>
        public static bool ExpectsHighEntropy(string extension, bool headerMatchesExtension) =>
            WithoutKnownHeader.Contains(extension) || (headerMatchesExtension && WithKnownHeader.Contains(extension));
    }
}
