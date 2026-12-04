// <copyright file="RequireTlsTests.cs" company="Fubar Development Junker">
// Copyright (c) Fubar Development Junker. All rights reserved.
// </copyright>

using System;
using System.IO;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

using FluentFTP;

using FubarDev.FtpServer.Authentication;

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

using Xunit;
using Xunit.Abstractions;

namespace FubarDev.FtpServer.Tests
{
    /// <summary>
    /// Tests for <see cref="AuthTlsOptions.RequireTlsForLogin"/> and
    /// <see cref="AuthTlsOptions.RequireProtectedDataConnections"/>, the opt-in guards against
    /// the FTP server accepting plaintext credentials or plaintext data transfers.
    /// </summary>
    public class RequireTlsTests
    {
        /// <summary>
        /// A plaintext <c>USER</c> must be rejected with <c>530</c> while
        /// <see cref="AuthTlsOptions.RequireTlsForLogin"/> is enabled and the control
        /// connection hasn't been secured with <c>AUTH TLS</c> yet.
        /// </summary>
        /// <returns>The task.</returns>
        [Fact(Timeout = 60000)]
        public async Task PlaintextUser_WhenTlsRequiredForLogin_IsRejectedWith530()
        {
            var host = new RequireTlsForLoginHost(RequireTlsForLoginHost.NullOutput);
            await host.InitializeAsync();
            try
            {
                using var client = new TcpClient();
                await client.ConnectAsync("127.0.0.1", host.Server.Port);
                using var stream = client.GetStream();

                await ReadReplyAsync(stream); // Greeting.
                await WriteCommandAsync(stream, "USER anonymous");
                var reply = await ReadReplyAsync(stream);

                Assert.StartsWith("530", reply);
                Assert.Contains("TLS required", reply);

                // Not just the reply code: USER must not have logged the connection in either.
                await WriteCommandAsync(stream, "PWD");
                var pwdReply = await ReadReplyAsync(stream);
                Assert.StartsWith("530 Not logged in", pwdReply);
            }
            finally
            {
                await host.DisposeAsync();
            }
        }

        /// <summary>
        /// A plaintext <c>PASS</c> (sent on its own, without a prior <c>USER</c>) must be
        /// rejected with <c>530</c> the same way <c>USER</c> is, and must not leave the
        /// connection logged in: a following command must still see <c>530 Not logged in.</c>.
        /// </summary>
        /// <returns>The task.</returns>
        [Fact(Timeout = 60000)]
        public async Task PlaintextPass_WhenTlsRequiredForLogin_IsRejectedWith530AndDoesNotLogIn()
        {
            var host = new RequireTlsForLoginHost(RequireTlsForLoginHost.NullOutput);
            await host.InitializeAsync();
            try
            {
                using var client = new TcpClient();
                await client.ConnectAsync("127.0.0.1", host.Server.Port);
                using var stream = client.GetStream();

                await ReadReplyAsync(stream); // Greeting.
                await WriteCommandAsync(stream, "PASS anything");
                var passReply = await ReadReplyAsync(stream);
                Assert.StartsWith("530", passReply);
                Assert.Contains("TLS required", passReply);

                await WriteCommandAsync(stream, "PWD");
                var pwdReply = await ReadReplyAsync(stream);
                Assert.StartsWith("530 Not logged in", pwdReply);
            }
            finally
            {
                await host.DisposeAsync();
            }
        }

        /// <summary>
        /// A plaintext <c>ACCT</c> must be rejected with <c>530</c> the same way <c>USER</c> is,
        /// and must not leave the connection logged in.
        /// </summary>
        /// <returns>The task.</returns>
        [Fact(Timeout = 60000)]
        public async Task PlaintextAcct_WhenTlsRequiredForLogin_IsRejectedWith530AndDoesNotLogIn()
        {
            var host = new RequireTlsForLoginHost(RequireTlsForLoginHost.NullOutput);
            await host.InitializeAsync();
            try
            {
                using var client = new TcpClient();
                await client.ConnectAsync("127.0.0.1", host.Server.Port);
                using var stream = client.GetStream();

                await ReadReplyAsync(stream); // Greeting.
                await WriteCommandAsync(stream, "ACCT anything");
                var acctReply = await ReadReplyAsync(stream);
                Assert.StartsWith("530", acctReply);
                Assert.Contains("TLS required", acctReply);

                await WriteCommandAsync(stream, "PWD");
                var pwdReply = await ReadReplyAsync(stream);
                Assert.StartsWith("530 Not logged in", pwdReply);
            }
            finally
            {
                await host.DisposeAsync();
            }
        }

        /// <summary>
        /// After a successful <c>AUTH TLS</c>, the (now encrypted) control connection may log
        /// in normally even though <see cref="AuthTlsOptions.RequireTlsForLogin"/> is enabled.
        /// </summary>
        /// <returns>The task.</returns>
        [Fact(Timeout = 60000)]
        public async Task User_AfterAuthTls_WhenTlsRequiredForLogin_Succeeds()
        {
            var host = new RequireTlsForLoginHost(RequireTlsForLoginHost.NullOutput);
            await host.InitializeAsync();
            try
            {
                using var client = CreateExplicitTlsClient(host.Server.Port, dataConnectionEncryption: false);
                await client.Connect();
                Assert.True(client.IsConnected);
            }
            finally
            {
                await host.DisposeAsync();
            }
        }

        /// <summary>
        /// When <see cref="AuthTlsOptions.RequireTlsForLogin"/> is left at its default
        /// (disabled), a plaintext login keeps working exactly as before.
        /// </summary>
        /// <returns>The task.</returns>
        [Fact(Timeout = 60000)]
        public async Task PlaintextUser_WhenTlsNotRequired_Succeeds()
        {
            var host = new RequireTlsForLoginHost(RequireTlsForLoginHost.NullOutput, requireTlsForLogin: false);
            await host.InitializeAsync();
            try
            {
                using var client = new TcpClient();
                await client.ConnectAsync("127.0.0.1", host.Server.Port);
                using var stream = client.GetStream();

                await ReadReplyAsync(stream); // Greeting.
                await WriteCommandAsync(stream, "USER anonymous");
                var reply = await ReadReplyAsync(stream);

                Assert.StartsWith("331", reply);
            }
            finally
            {
                await host.DisposeAsync();
            }
        }

        /// <summary>
        /// A data-transfer command without <c>PROT P</c> must be rejected with <c>521</c> while
        /// <see cref="AuthTlsOptions.RequireProtectedDataConnections"/> is enabled, and no data
        /// may cross the data connection. Driven over a raw socket rather than FluentFTP:
        /// FluentFTP's high-level <c>UploadBytes</c> does not reliably surface the rejection as a
        /// thrown exception. <c>STOR</c> is one of <see cref="RequireTlsCommandMiddleware"/>'s
        /// fast-path commands, so it is rejected immediately - no <c>150</c> is ever sent; see
        /// <see cref="RequireTlsBypassTests.SiteBlst_WithoutProtP_IsRejectedWith521"/> for a
        /// command that goes through the choke point instead, which still sends <c>150</c> first.
        /// </summary>
        /// <returns>The task.</returns>
        [Fact(Timeout = 60000)]
        public async Task Upload_WithoutProtP_WhenDataConnectionsMustBeProtected_IsRejectedWith521()
        {
            var host = new RequireProtectedDataConnectionsHost(RequireProtectedDataConnectionsHost.NullOutput);
            await host.InitializeAsync();
            try
            {
                using var client = new TcpClient();
                await client.ConnectAsync("127.0.0.1", host.Server.Port);
                using var stream = client.GetStream();

                await ReadReplyAsync(stream); // Greeting.
                await WriteCommandAsync(stream, "USER anonymous");
                await ReadReplyAsync(stream);
                await WriteCommandAsync(stream, "PASS test@test.net");
                await ReadReplyAsync(stream);
                await WriteCommandAsync(stream, "PASV");
                var pasvReply = await ReadReplyAsync(stream);
                var dataPort = ParsePasvPort(pasvReply);

                await WriteCommandAsync(stream, "STOR plain.txt");
                Assert.StartsWith("521", await ReadLineAsync(stream));

                // No file content may have crossed the data connection: connect to the
                // advertised port and confirm nothing is ever sent over it.
                using var data = new TcpClient();
                await data.ConnectAsync("127.0.0.1", dataPort);
                var buffer = new byte[1];
                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
                try
                {
                    var read = await data.GetStream().ReadAsync(buffer, cts.Token);
                    Assert.Equal(0, read);
                }
                catch (OperationCanceledException) when (cts.IsCancellationRequested)
                {
                    // Nothing arrived before the timeout - also acceptable.
                }
            }
            finally
            {
                await host.DisposeAsync();
            }
        }

        /// <summary>
        /// A plaintext login attempt rejected by <see cref="AuthTlsOptions.RequireTlsForLogin"/>
        /// must be logged once, as a warning naming the client and the attempted user name, so an
        /// operator can see who still tries to connect without TLS. The password must never be
        /// logged.
        /// </summary>
        /// <returns>The task.</returns>
        [Fact(Timeout = 60000)]
        public async Task PlaintextLogin_WhenTlsRequiredForLogin_IsLoggedAsWarningWithUserNameButNoPassword()
        {
            var loggerProvider = new RecordingLoggerProvider();
            var host = new RequireTlsForLoginHost(RequireTlsForLoginHost.NullOutput, loggerProvider: loggerProvider);
            await host.InitializeAsync();
            try
            {
                using var client = new TcpClient();
                await client.ConnectAsync("127.0.0.1", host.Server.Port);
                using var stream = client.GetStream();

                await ReadReplyAsync(stream); // Greeting.
                await WriteCommandAsync(stream, "USER bob");
                Assert.StartsWith("530", await ReadReplyAsync(stream));
                await WriteCommandAsync(stream, "PASS s3cret-password");
                Assert.StartsWith("530", await ReadReplyAsync(stream));
            }
            finally
            {
                await host.DisposeAsync();
            }

            var warning = Assert.Single(
                loggerProvider.Entries,
                e => e.Category == typeof(RequireTlsCommandMiddleware).FullName && e.Level == LogLevel.Warning);
            Assert.Contains("127.0.0.1", warning.Message);
            Assert.Contains("user bob", warning.Message);
            Assert.DoesNotContain(loggerProvider.Entries, e => e.Message.Contains("s3cret-password"));
        }

        /// <summary>
        /// Any failed login - here a wrong user/password while plaintext logins are allowed - must
        /// be logged as a warning with the user name the client tried, its address and that it
        /// used plain FTP. The password must never be logged.
        /// </summary>
        /// <returns>The task.</returns>
        [Fact(Timeout = 60000)]
        public async Task FailedLogin_IsLoggedAsWarningWithTriedUserName()
        {
            var loggerProvider = new RecordingLoggerProvider();
            var host = new RequireTlsForLoginHost(
                RequireTlsForLoginHost.NullOutput,
                requireTlsForLogin: false,
                loggerProvider: loggerProvider);
            await host.InitializeAsync();
            try
            {
                using var client = new TcpClient();
                await client.ConnectAsync("127.0.0.1", host.Server.Port);
                using var stream = client.GetStream();

                await ReadReplyAsync(stream); // Greeting.
                await WriteCommandAsync(stream, "USER bob");
                Assert.StartsWith("331", await ReadReplyAsync(stream));
                await WriteCommandAsync(stream, "PASS wrong-password");
                Assert.StartsWith("530", await ReadReplyAsync(stream));
            }
            finally
            {
                await host.DisposeAsync();
            }

            var warning = Assert.Single(
                loggerProvider.Entries,
                e => e.Category == typeof(FtpLoginStateMachine).FullName && e.Level == LogLevel.Warning);
            Assert.Contains("PASS", warning.Message);
            Assert.Contains("127.0.0.1", warning.Message);
            Assert.Contains("plain FTP", warning.Message);
            Assert.Contains("user bob", warning.Message);
            Assert.DoesNotContain(loggerProvider.Entries, e => e.Message.Contains("wrong-password"));
        }

        /// <summary>
        /// A failed login over FTPS is logged the same way, marked as FTPS.
        /// </summary>
        /// <returns>The task.</returns>
        [Fact(Timeout = 60000)]
        public async Task FailedLogin_OverFtps_IsLoggedAsWarningWithTriedUserName()
        {
            var loggerProvider = new RecordingLoggerProvider();
            var host = new RequireTlsForLoginHost(RequireTlsForLoginHost.NullOutput, loggerProvider: loggerProvider);
            await host.InitializeAsync();
            try
            {
                using var client = new AsyncFtpClient("127.0.0.1", "bob", "wrong-password", host.Server.Port);
                client.Config.EncryptionMode = FtpEncryptionMode.Explicit;
                client.Config.ValidateAnyCertificate = true;
                await Assert.ThrowsAnyAsync<Exception>(() => client.Connect());
            }
            finally
            {
                await host.DisposeAsync();
            }

            var warning = Assert.Single(
                loggerProvider.Entries,
                e => e.Category == typeof(FtpLoginStateMachine).FullName && e.Level == LogLevel.Warning);
            Assert.Contains("FTPS", warning.Message);
            Assert.DoesNotContain("plain FTP", warning.Message);
            Assert.Contains("user bob", warning.Message);
            Assert.DoesNotContain(loggerProvider.Entries, e => e.Message.Contains("wrong-password"));
        }

        /// <summary>
        /// The logged user must be the one the password is actually checked against: a second,
        /// out-of-sequence <c>USER</c> is refused with <c>503</c> and must not replace it.
        /// </summary>
        /// <returns>The task.</returns>
        [Fact(Timeout = 60000)]
        public async Task FailedLogin_AfterOutOfSequenceUser_IsLoggedWithTheCheckedUser()
        {
            var loggerProvider = new RecordingLoggerProvider();
            var host = new RequireTlsForLoginHost(
                RequireTlsForLoginHost.NullOutput,
                requireTlsForLogin: false,
                loggerProvider: loggerProvider);
            await host.InitializeAsync();
            try
            {
                using var client = new TcpClient();
                await client.ConnectAsync("127.0.0.1", host.Server.Port);
                using var stream = client.GetStream();

                await ReadReplyAsync(stream); // Greeting.
                await WriteCommandAsync(stream, "USER alice");
                Assert.StartsWith("331", await ReadReplyAsync(stream));
                await WriteCommandAsync(stream, "USER bob");
                Assert.StartsWith("503", await ReadReplyAsync(stream));
                await WriteCommandAsync(stream, "PASS wrong-password");
                Assert.StartsWith("530", await ReadReplyAsync(stream));
            }
            finally
            {
                await host.DisposeAsync();
            }

            var warning = Assert.Single(
                loggerProvider.Entries,
                e => e.Category == typeof(FtpLoginStateMachine).FullName && e.Level == LogLevel.Warning);
            Assert.Contains("user alice", warning.Message);
            Assert.DoesNotContain("bob", warning.Message);
        }

        /// <summary>
        /// A client-supplied user name must not be able to forge log lines or flood the log:
        /// line breaks are replaced and the name is capped.
        /// </summary>
        /// <returns>The task.</returns>
        [Fact(Timeout = 60000)]
        public async Task PlaintextLogin_WithControlCharactersInUserName_IsLoggedSanitized()
        {
            var loggerProvider = new RecordingLoggerProvider();
            var host = new RequireTlsForLoginHost(RequireTlsForLoginHost.NullOutput, loggerProvider: loggerProvider);
            await host.InitializeAsync();
            try
            {
                using var client = new TcpClient();
                await client.ConnectAsync("127.0.0.1", host.Server.Port);
                using var stream = client.GetStream();

                await ReadReplyAsync(stream); // Greeting.
                await WriteCommandAsync(stream, "USER a\nFAKE LOG LINE" + new string('x', 100));
                Assert.StartsWith("530", await ReadReplyAsync(stream));
            }
            finally
            {
                await host.DisposeAsync();
            }

            var warning = Assert.Single(
                loggerProvider.Entries,
                e => e.Category == typeof(RequireTlsCommandMiddleware).FullName && e.Level == LogLevel.Warning);
            Assert.DoesNotContain("\n", warning.Message);
            Assert.Contains("user a?FAKE LOG LINE", warning.Message);
            Assert.DoesNotContain(new string('x', 100), warning.Message);
            Assert.Contains("...", warning.Message);
        }

        /// <summary>
        /// With <see cref="AuthTlsOptions.WarnOnPlaintextLogin"/> on and TLS not required, a
        /// plaintext login is still allowed, but logged as a warning naming the client and user.
        /// </summary>
        /// <returns>The task.</returns>
        [Fact(Timeout = 60000)]
        public async Task PlaintextLogin_WhenWarnOnPlaintextLogin_IsAllowedAndLoggedAsWarning()
        {
            var loggerProvider = new RecordingLoggerProvider();
            var host = new RequireTlsForLoginHost(
                RequireTlsForLoginHost.NullOutput,
                requireTlsForLogin: false,
                loggerProvider: loggerProvider,
                warnOnPlaintextLogin: true);
            await host.InitializeAsync();
            try
            {
                using var client = new TcpClient();
                await client.ConnectAsync("127.0.0.1", host.Server.Port);
                using var stream = client.GetStream();

                await ReadReplyAsync(stream); // Greeting.
                await WriteCommandAsync(stream, "USER anonymous");
                Assert.StartsWith("331", await ReadReplyAsync(stream));
                await WriteCommandAsync(stream, "PASS test@test.net");
                Assert.StartsWith("230", await ReadReplyAsync(stream));
            }
            finally
            {
                await host.DisposeAsync();
            }

            var warning = Assert.Single(
                loggerProvider.Entries,
                e => e.Category == typeof(RequireTlsCommandMiddleware).FullName && e.Level == LogLevel.Warning);
            Assert.Contains("127.0.0.1", warning.Message);
            Assert.Contains("user anonymous", warning.Message);
            Assert.DoesNotContain(loggerProvider.Entries, e => e.Message.Contains("test@test.net"));
        }

        /// <summary>
        /// <see cref="AuthTlsOptions.WarnOnPlaintextLogin"/> is opt-in: by default a plaintext login
        /// that's allowed logs no warning.
        /// </summary>
        /// <returns>The task.</returns>
        [Fact(Timeout = 60000)]
        public async Task PlaintextLogin_ByDefault_IsNotLoggedAsWarning()
        {
            var loggerProvider = new RecordingLoggerProvider();
            var host = new RequireTlsForLoginHost(
                RequireTlsForLoginHost.NullOutput,
                requireTlsForLogin: false,
                loggerProvider: loggerProvider);
            await host.InitializeAsync();
            try
            {
                using var client = new TcpClient();
                await client.ConnectAsync("127.0.0.1", host.Server.Port);
                using var stream = client.GetStream();

                await ReadReplyAsync(stream); // Greeting.
                await WriteCommandAsync(stream, "USER anonymous");
                Assert.StartsWith("331", await ReadReplyAsync(stream));
            }
            finally
            {
                await host.DisposeAsync();
            }

            Assert.DoesNotContain(
                loggerProvider.Entries,
                e => e.Category == typeof(RequireTlsCommandMiddleware).FullName && e.Level >= LogLevel.Warning);
        }

        /// <summary>
        /// A login over FTPS is not a plaintext login: no warning even with
        /// <see cref="AuthTlsOptions.WarnOnPlaintextLogin"/> on.
        /// </summary>
        /// <returns>The task.</returns>
        [Fact(Timeout = 60000)]
        public async Task FtpsLogin_WhenWarnOnPlaintextLogin_IsNotLoggedAsWarning()
        {
            var loggerProvider = new RecordingLoggerProvider();
            var host = new RequireTlsForLoginHost(
                RequireTlsForLoginHost.NullOutput,
                requireTlsForLogin: false,
                loggerProvider: loggerProvider,
                warnOnPlaintextLogin: true);
            await host.InitializeAsync();
            try
            {
                using var client = CreateExplicitTlsClient(host.Server.Port, dataConnectionEncryption: false);
                await client.Connect();
            }
            finally
            {
                await host.DisposeAsync();
            }

            Assert.DoesNotContain(
                loggerProvider.Entries,
                e => e.Category == typeof(RequireTlsCommandMiddleware).FullName && e.Level >= LogLevel.Warning);
        }

        /// <summary>
        /// Once the client has selected <c>PROT P</c>, data transfers succeed even while
        /// <see cref="AuthTlsOptions.RequireProtectedDataConnections"/> is enabled.
        /// </summary>
        /// <returns>The task.</returns>
        [Fact(Timeout = 60000)]
        public async Task Upload_WithProtP_WhenDataConnectionsMustBeProtected_Succeeds()
        {
            var host = new RequireProtectedDataConnectionsHost(RequireProtectedDataConnectionsHost.NullOutput);
            await host.InitializeAsync();
            try
            {
                using var client = CreateExplicitTlsClient(host.Server.Port, dataConnectionEncryption: true);
                await client.Connect();

                await client.UploadBytes(Encoding.UTF8.GetBytes("protected upload"), "protected.txt");

                var temp = new MemoryStream();
                await client.DownloadStream(temp, "protected.txt");
                Assert.Equal("protected upload", Encoding.UTF8.GetString(temp.ToArray()));
            }
            finally
            {
                await host.DisposeAsync();
            }
        }

        private static IServiceCollection AddLoggerProvider(IServiceCollection services, ILoggerProvider? loggerProvider)
        {
            return loggerProvider == null ? services : services.AddSingleton(loggerProvider);
        }

        private static AsyncFtpClient CreateExplicitTlsClient(int port, bool dataConnectionEncryption)
        {
            var client = new AsyncFtpClient("127.0.0.1", "anonymous", "test@test.net", port);
            client.Config.EncryptionMode = FtpEncryptionMode.Explicit;
            client.Config.DataConnectionEncryption = dataConnectionEncryption;
            client.Config.ValidateAnyCertificate = true;
            return client;
        }

        private static async Task WriteCommandAsync(NetworkStream stream, string command)
        {
            var bytes = Encoding.ASCII.GetBytes(command + "\r\n");
            await stream.WriteAsync(bytes);
            await stream.FlushAsync();
        }

        /// <summary>
        /// Reads lines until a final (non-continuation) FTP reply line, e.g. <c>530 Not logged in.</c>.
        /// A single <see cref="NetworkStream.ReadAsync(System.Memory{byte})"/> call is not
        /// guaranteed to return exactly one reply (or a whole one): TCP gives no such boundary.
        /// </summary>
        private static async Task<string> ReadReplyAsync(NetworkStream stream)
        {
            while (true)
            {
                var line = await ReadLineAsync(stream);
                if (line.Length >= 4 && char.IsDigit(line[0]) && line[3] == ' ')
                {
                    return line;
                }
            }
        }

        private static async Task<string> ReadLineAsync(NetworkStream stream)
        {
            var builder = new StringBuilder();
            var buffer = new byte[1];
            while (true)
            {
                var read = await stream.ReadAsync(buffer, CancellationToken.None);
                if (read == 0)
                {
                    throw new EndOfStreamException(builder.ToString());
                }

                if (buffer[0] == '\n')
                {
                    return builder.ToString().TrimEnd('\r');
                }

                builder.Append((char)buffer[0]);
            }
        }

        private static int ParsePasvPort(string pasvReply)
        {
            var match = Regex.Match(pasvReply, @"\((\d+),(\d+),(\d+),(\d+),(\d+),(\d+)\)");
            return (int.Parse(match.Groups[5].Value) * 256) + int.Parse(match.Groups[6].Value);
        }

        private static X509Certificate2 CreateSelfSignedCertificate()
        {
            using var rsa = RSA.Create(2048);
            var request = new CertificateRequest(
                "CN=localhost",
                rsa,
                HashAlgorithmName.SHA256,
                RSASignaturePadding.Pkcs1);

            var certificate = request.CreateSelfSigned(
                DateTimeOffset.UtcNow.AddMinutes(-5),
                DateTimeOffset.UtcNow.AddMinutes(5));

#pragma warning disable SYSLIB0057 // X509CertificateLoader isn't available on netstandard2.1.
            return new X509Certificate2(
                certificate.Export(X509ContentType.Pfx),
                (string?)null,
                X509KeyStorageFlags.Exportable);
#pragma warning restore SYSLIB0057
        }

        /// <summary>
        /// A server configured with a self-signed certificate and
        /// <see cref="AuthTlsOptions.RequireTlsForLogin"/>.
        /// </summary>
        private sealed class RequireTlsForLoginHost : FtpServerTestsBase
        {
            public static readonly ITestOutputHelper NullOutput = new NullTestOutputHelper();

            private readonly bool _requireTlsForLogin;
            private readonly ILoggerProvider? _loggerProvider;
            private readonly bool _warnOnPlaintextLogin;

            public RequireTlsForLoginHost(
                ITestOutputHelper testOutputHelper,
                bool requireTlsForLogin = true,
                ILoggerProvider? loggerProvider = null,
                bool warnOnPlaintextLogin = false)
                : base(testOutputHelper)
            {
                _requireTlsForLogin = requireTlsForLogin;
                _loggerProvider = loggerProvider;
                _warnOnPlaintextLogin = warnOnPlaintextLogin;
            }

            protected override IServiceCollection Configure(IServiceCollection services)
            {
                var certificate = CreateSelfSignedCertificate();
                return AddLoggerProvider(base.Configure(services), _loggerProvider)
                   .Configure<AuthTlsOptions>(
                        opt =>
                        {
                            opt.ServerCertificate = certificate;
                            opt.RequireTlsForLogin = _requireTlsForLogin;
                            opt.WarnOnPlaintextLogin = _warnOnPlaintextLogin;
                        });
            }
        }

        /// <summary>
        /// A server configured with a self-signed certificate and
        /// <see cref="AuthTlsOptions.RequireProtectedDataConnections"/>.
        /// </summary>
        private sealed class RequireProtectedDataConnectionsHost : FtpServerTestsBase
        {
            public static readonly ITestOutputHelper NullOutput = new NullTestOutputHelper();

            private readonly ILoggerProvider? _loggerProvider;

            public RequireProtectedDataConnectionsHost(
                ITestOutputHelper testOutputHelper,
                ILoggerProvider? loggerProvider = null)
                : base(testOutputHelper)
            {
                _loggerProvider = loggerProvider;
            }

            protected override IServiceCollection Configure(IServiceCollection services)
            {
                var certificate = CreateSelfSignedCertificate();
                return AddLoggerProvider(base.Configure(services), _loggerProvider)
                   .Configure<AuthTlsOptions>(
                        opt =>
                        {
                            opt.ServerCertificate = certificate;
                            opt.RequireProtectedDataConnections = true;
                        });
            }
        }

        private sealed class NullTestOutputHelper : ITestOutputHelper
        {
            public void WriteLine(string message)
            {
            }

            public void WriteLine(string format, params object[] args)
            {
            }
        }
    }
}
