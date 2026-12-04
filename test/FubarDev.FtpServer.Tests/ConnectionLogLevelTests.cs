// <copyright file="ConnectionLogLevelTests.cs" company="Fubar Development Junker">
// Copyright (c) Fubar Development Junker. All rights reserved.
// </copyright>

using System;
using System.Diagnostics;
using System.Net.Sockets;
using System.Threading.Tasks;

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

using Xunit;
using Xunit.Abstractions;

namespace FubarDev.FtpServer.Tests
{
    public class ConnectionLogLevelTests : FtpServerTestsBase
    {
        private readonly RecordingLoggerProvider _loggerProvider = new RecordingLoggerProvider();

        public ConnectionLogLevelTests(ITestOutputHelper testOutputHelper)
            : base(testOutputHelper)
        {
        }

        /// <summary>
        /// An ordinary connect/disconnect (e.g. a health probe) must not be logged at
        /// Information level or higher for the per-connection <see cref="FtpConnection"/>
        /// category, so that frequent probes don't flood Information-level logging.
        /// </summary>
        /// <returns>The task.</returns>
        [Fact]
        public async Task OrdinaryDisconnectIsNotLoggedAtInformationLevelAsync()
        {
            using (var client = new TcpClient())
            {
                await client.ConnectAsync("127.0.0.1", Server.Port);
                client.Close();
            }

            await WaitUntilAsync(() => Server.Statistics.TotalConnections >= 1);
            await WaitUntilAsync(() => Server.Statistics.ActiveConnections == 0);

            Assert.Equal(0, Server.Statistics.ActiveConnections);

            var offendingEntries = _loggerProvider.Entries.FindAll(
                e => e.Category == "FubarDev.FtpServer.FtpConnection" && e.Level >= LogLevel.Information);

            Assert.Empty(offendingEntries);
        }

        /// <inheritdoc />
        protected override IServiceCollection Configure(IServiceCollection services)
        {
            services = base.Configure(services);
            services.AddSingleton<ILoggerProvider>(_loggerProvider);
            return services;
        }

        private static async Task WaitUntilAsync(Func<bool> condition)
        {
            var stopwatch = Stopwatch.StartNew();
            while (!condition() && stopwatch.Elapsed < TimeSpan.FromSeconds(10))
            {
                await Task.Delay(50);
            }
        }
    }
}
