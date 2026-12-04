// <copyright file="AuthTlsOptions.cs" company="Fubar Development Junker">
// Copyright (c) Fubar Development Junker. All rights reserved.
// </copyright>

using System.Security.Cryptography.X509Certificates;

namespace FubarDev.FtpServer
{
    /// <summary>
    /// Options for SSL/TLS connections.
    /// </summary>
    public class AuthTlsOptions
    {
        /// <summary>
        /// Gets or sets the server certificate.
        /// </summary>
        public X509Certificate? ServerCertificate { get; set; }

        /// <summary>
        /// Gets or sets a value indicating whether implicit FTPS is used.
        /// </summary>
        public bool ImplicitFtps { get; set; }

        /// <summary>
        /// Gets or sets whether a client must secure the control connection with <c>AUTH TLS</c>
        /// before issuing login commands such as <c>USER</c>, <c>PASS</c> and <c>ACCT</c>.
        /// <see cref="TlsRequirement.True"/> rejects those commands with <c>530</c> until the
        /// control connection is TLS-secured, and logs each rejected <c>USER</c>.
        /// <see cref="TlsRequirement.Warning"/> allows plaintext logins but logs each one as a
        /// warning. Defaults to <see cref="TlsRequirement.False"/> so existing deployments keep
        /// accepting plaintext logins unless they opt in.
        /// </summary>
        public TlsRequirement RequireTlsForLogin { get; set; }

        /// <summary>
        /// Gets or sets a value indicating whether every command that opens a data connection
        /// (<c>RETR</c>, <c>STOR</c>, <c>APPE</c>, <c>LIST</c>, <c>NLST</c>, <c>MLSD</c>,
        /// <c>SITE BLST</c>, ...) requires the client to have selected <c>PROT P</c>
        /// beforehand. When enabled, those commands are rejected with <c>521</c> until the
        /// client switches the data channel protection level to <c>P</c>. Defaults to
        /// <see langword="false"/> so existing deployments keep allowing plaintext data
        /// connections unless they opt in. This does not by itself protect credentials (see
        /// <see cref="RequireTlsForLogin"/>) or control-channel-only listings such as
        /// <c>STAT</c>/<c>MLST</c>, which never open a data connection.
        /// </summary>
        public bool RequireProtectedDataConnections { get; set; }
    }
}
