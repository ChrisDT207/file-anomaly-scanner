using System;
using System.Buffers;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using FileAnomalyScanner.Interfaces;

namespace FileAnomalyScanner.Services
{
    public class StreamingFileInspector : IStreamingFileInspector
    {
        private const int ChunkSize = 64 * 1024; // 64 KB rented buffer
        private const int HeaderCaptureSize = 256 * 1024; // Leading bytes kept for magic byte, signature and URL checks
        private const int TextSnippetCaptureSize = 64 * 1024; // 64 KB for text/script snippet extraction

        private static readonly byte[] DosStubBytes = Encoding.ASCII.GetBytes("This program cannot be run in DOS mode");

        public async Task<StreamingScanResult> InspectStreamAsync(
            Stream stream, 
            CancellationToken cancellationToken = default)
        {
            var byteCounts = new long[256];
            byte[] headerBuffer = new byte[stream.CanSeek ? (int)Math.Min(stream.Length, HeaderCaptureSize) : HeaderCaptureSize];
            int headerBytesCaptured = 0;

            // DOS stub search carries the tail of each chunk over, so a stub split across two chunks is still found
            int overlap = DosStubBytes.Length - 1;
            byte[] seam = new byte[overlap * 2];
            int seamLength = 0;
            long dosStubOffset = -1;
            var blockCounts = new int[256];

            using var sha256 = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            byte[] rentedBuffer = ArrayPool<byte>.Shared.Rent(ChunkSize);

            long totalBytes = 0;
            double peakBlockEntropy = 0.0;
            bool hasHighEntropyBlock = false;

            try
            {
                int bytesRead;
                while ((bytesRead = await stream.ReadAsync(rentedBuffer.AsMemory(0, ChunkSize), cancellationToken)) > 0)
                {
                    if (dosStubOffset < 0)
                    {
                        int head = Math.Min(overlap, bytesRead);
                        Buffer.BlockCopy(rentedBuffer, 0, seam, seamLength, head);
                        int seamHit = seam.AsSpan(0, seamLength + head).IndexOf(DosStubBytes);
                        int hit = rentedBuffer.AsSpan(0, bytesRead).IndexOf(DosStubBytes);
                        if (seamHit >= 0) dosStubOffset = totalBytes - seamLength + seamHit;
                        else if (hit >= 0) dosStubOffset = totalBytes + hit;

                        if (bytesRead >= overlap)
                        {
                            Buffer.BlockCopy(rentedBuffer, bytesRead - overlap, seam, 0, overlap);
                            seamLength = overlap;
                        }
                        else
                        {
                            // Short read: keep the last bytes of what the seam now holds
                            int held = seamLength + head;
                            int keep = Math.Min(overlap, held);
                            Buffer.BlockCopy(seam, held - keep, seam, 0, keep);
                            seamLength = keep;
                        }
                    }

                    totalBytes += bytesRead;

                    // 1. Incrementally hash without storing bytes in memory
                    sha256.AppendData(rentedBuffer, 0, bytesRead);

                    // 2. Capture header bytes for MagicByteValidator and PE checks
                    if (headerBytesCaptured < headerBuffer.Length)
                    {
                        int toCopy = Math.Min(bytesRead, headerBuffer.Length - headerBytesCaptured);
                        Buffer.BlockCopy(rentedBuffer, 0, headerBuffer, headerBytesCaptured, toCopy);
                        headerBytesCaptured += toCopy;
                    }

                    // 3. Update frequency histogram and calculate local chunk entropy
                    Array.Clear(blockCounts);
                    for (int i = 0; i < bytesRead; i++)
                    {
                        byte b = rentedBuffer[i];
                        byteCounts[b]++;
                        blockCounts[b]++;
                    }

                    // Sliding/stepped window entropy
                    if (bytesRead >= 256)
                    {
                        double blockEntropy = CalculateLocalEntropy(blockCounts, bytesRead);
                        if (blockEntropy > peakBlockEntropy)
                        {
                            peakBlockEntropy = blockEntropy;
                        }

                        // Packed or encrypted payload sections (common in crypters and ransomware overlays)
                        if (blockEntropy >= 7.85)
                        {
                            hasHighEntropyBlock = true;
                        }
                    }
                }

                // Compute overall Shannon Entropy from histogram
                double overallEntropy = CalculateEntropyFromHistogram(byteCounts, totalBytes);
                string hashString = Convert.ToHexString(sha256.GetHashAndReset()).ToLowerInvariant();

                // Format actual captured header
                byte[] actualHeader = headerBytesCaptured == headerBuffer.Length
                    ? headerBuffer
                    : headerBuffer.AsSpan(0, headerBytesCaptured).ToArray();

                // Decode text snippet for AST inspection
                string textSnippet = Encoding.UTF8.GetString(actualHeader, 0, Math.Min(actualHeader.Length, TextSnippetCaptureSize));

                return new StreamingScanResult(
                    hashString,
                    Math.Round(overallEntropy, 4),
                    Math.Round(peakBlockEntropy, 4),
                    actualHeader,
                    totalBytes,
                    hasHighEntropyBlock,
                    textSnippet,
                    dosStubOffset
                );
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(rentedBuffer);
            }
        }

        private static double CalculateEntropyFromHistogram(long[] counts, long total)
        {
            if (total == 0) return 0.0;
            double entropy = 0.0;
            for (int i = 0; i < 256; i++)
            {
                if (counts[i] == 0) continue;
                double p = (double)counts[i] / total;
                entropy -= p * Math.Log2(p);
            }
            return entropy;
        }

        private static double CalculateLocalEntropy(int[] counts, int total)
        {
            if (total == 0) return 0.0;
            double entropy = 0.0;
            for (int i = 0; i < 256; i++)
            {
                if (counts[i] == 0) continue;
                double p = (double)counts[i] / total;
                entropy -= p * Math.Log2(p);
            }
            return entropy;
        }
    }
}
