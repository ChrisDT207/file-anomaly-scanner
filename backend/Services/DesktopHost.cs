using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using System.Net.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;
using FileAnomalyScanner.Interfaces;
using FileAnomalyScanner.Services;

namespace FileAnomalyScanner.Services
{
    public static class DesktopHost
    {
        private static WebApplication? _app;
        private static CancellationTokenSource? _cts;

        public static string BaseUrl { get; } = "http://127.0.0.1:5000";

        // The UI sends batches of about 32 MB; only a single large file makes a request bigger. Keep in sync with apiService.js.
        public const long MaxScanRequestBytes = 2050L * 1024 * 1024;

        public static async Task StartAsync()
        {
            if (_app != null) return;

            _cts = new CancellationTokenSource();

            var builder = WebApplication.CreateBuilder(new WebApplicationOptions
            {
                ContentRootPath = AppContext.BaseDirectory,
                WebRootPath = Path.Combine(AppContext.BaseDirectory, "wwwroot")
            });

            builder.WebHost.UseUrls(BaseUrl);

            // The API can delete files, so other websites must not reach it: no CORS, and only local host names (blocks DNS rebinding)
            builder.Configuration["AllowedHosts"] = "127.0.0.1;localhost";

            builder.Services.AddSingleton<ISecuritySettingsService, SecuritySettingsService>();

            // Singletons, so their result caches and rate-limit state last for the whole session
            builder.Services.AddSingleton<IVirusTotalService>(sp =>
                new VirusTotalService(CreateHttpClient(), sp.GetRequiredService<ISecuritySettingsService>()));
            builder.Services.AddSingleton<ISafeBrowsingService>(sp =>
                new SafeBrowsingService(CreateHttpClient(), sp.GetRequiredService<ISecuritySettingsService>()));

            builder.Services.AddSingleton<IMagicByteValidator, MagicByteValidator>();
            builder.Services.AddSingleton<IEntropyCalculator, EntropyCalculator>();
            builder.Services.AddSingleton<IArchiveExtractorService, ArchiveExtractorService>();
            builder.Services.AddSingleton<ISuspiciousSignatureManager, SuspiciousSignatureManager>();
            builder.Services.AddSingleton<IStreamingFileInspector, StreamingFileInspector>();
            builder.Services.AddSingleton<IPowerShellAstScanner, PowerShellAstScanner>();
            builder.Services.AddSingleton<IFileRemediationService, FileRemediationService>();
            builder.Services.AddSingleton<IReportGenerator, ReportGenerator>();
            builder.Services.AddScoped<IScannerManager, ScannerManager>();

            builder.Services.AddControllers();

            _app = builder.Build();

            var wwwrootDir = Path.Combine(AppContext.BaseDirectory, "wwwroot");
            if (Directory.Exists(wwwrootDir))
            {
                _app.UseDefaultFiles();
                _app.UseStaticFiles(new StaticFileOptions
                {
                    FileProvider = new PhysicalFileProvider(wwwrootDir),
                    OnPrepareResponse = ctx =>
                    {
                        ctx.Context.Response.Headers["Cache-Control"] = "no-cache, no-store, must-revalidate";
                        ctx.Context.Response.Headers["Pragma"] = "no-cache";
                        ctx.Context.Response.Headers["Expires"] = "0";
                    }
                });
            }

            _app.MapControllers();

            if (Directory.Exists(wwwrootDir))
            {
                _app.MapFallbackToFile("index.html");
            }

            await _app.StartAsync(_cts.Token);
        }

        private static HttpClient CreateHttpClient() =>
            new(new SocketsHttpHandler { PooledConnectionLifetime = TimeSpan.FromMinutes(5) });

        public static async Task StopAsync()
        {
            if (_app != null)
            {
                _cts?.Cancel();
                await _app.StopAsync();
                await _app.DisposeAsync();
                _app = null;
            }
        }
    }
}
