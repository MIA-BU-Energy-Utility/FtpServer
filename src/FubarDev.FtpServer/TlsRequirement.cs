// <copyright file="TlsRequirement.cs" company="Fubar Development Junker">
// Copyright (c) Fubar Development Junker. All rights reserved.
// </copyright>

namespace FubarDev.FtpServer
{
    /// <summary>
    /// How strictly <see cref="AuthTlsOptions.RequireTlsForLogin"/> requires TLS before login.
    /// </summary>
    /// <remarks>
    /// The members are named <c>False</c> and <c>True</c> so a configuration written when
    /// <see cref="AuthTlsOptions.RequireTlsForLogin"/> was a <see langword="bool"/>
    /// (<c>"RequireTlsForLogin": true</c>) still binds to the same behavior.
    /// </remarks>
    public enum TlsRequirement
    {
        /// <summary>
        /// Plaintext logins are allowed and not logged.
        /// </summary>
        False = 0,

        /// <summary>
        /// Plaintext logins are rejected with <c>530</c> and logged as a warning.
        /// </summary>
        True = 1,

        /// <summary>
        /// Plaintext logins are allowed, but each one is logged as a warning, to find the clients
        /// that still log in without TLS before switching to <see cref="True"/>.
        /// </summary>
        Warning = 2,
    }
}
