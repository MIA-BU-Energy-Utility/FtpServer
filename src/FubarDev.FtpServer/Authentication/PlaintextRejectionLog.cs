// <copyright file="PlaintextRejectionLog.cs" company="Fubar Development Junker">
// Copyright (c) Fubar Development Junker. All rights reserved.
// </copyright>

using System;

using FubarDev.FtpServer.Features;

using Microsoft.Extensions.Logging;

namespace FubarDev.FtpServer.Authentication
{
    /// <summary>
    /// Logs a command rejected because <see cref="AuthTlsOptions"/> requires TLS, so an operator
    /// can see which clients and users still try to use plaintext FTP.
    /// </summary>
    internal static class PlaintextRejectionLog
    {
        /// <summary>
        /// Logs the rejection as a warning. Only the command name is logged, never its argument
        /// (for <c>PASS</c> that's the password) - except for <c>USER</c>, whose argument is the
        /// user name being attempted.
        /// </summary>
        /// <param name="logger">The logger, or <see langword="null"/> to log nothing.</param>
        /// <param name="connection">The connection the command arrived on.</param>
        /// <param name="command">The rejected command.</param>
        /// <param name="reason">Which requirement the command violated.</param>
        /// <param name="attemptedUserName">
        /// The user name from an earlier <c>USER</c> on this connection, used when the command
        /// itself doesn't name a user and nobody is logged in yet.
        /// </param>
        public static void Log(
            ILogger? logger,
            IFtpConnection connection,
            FtpCommand command,
            string reason,
            string? attemptedUserName = null)
        {
            if (logger == null || !logger.IsEnabled(LogLevel.Warning))
            {
                return;
            }

            logger.LogWarning(
                "Rejected plaintext {Command} from {RemoteEndPoint} (user: {UserName}): {Reason}",
                command.Name,
                connection.Features.Get<IConnectionFeature>()?.RemoteEndPoint,
                GetUserName(connection, command) ?? attemptedUserName ?? "<unknown>",
                reason);
        }

        /// <summary>
        /// Gets the user name a <c>USER</c> command names, or <see langword="null"/> for any
        /// other command.
        /// </summary>
        /// <param name="command">The command.</param>
        /// <returns>The user name, if any.</returns>
        public static string? GetUserCommandName(FtpCommand command)
        {
            return string.Equals(command.Name, "USER", StringComparison.OrdinalIgnoreCase)
                && !string.IsNullOrWhiteSpace(command.Argument)
                    ? command.Argument
                    : null;
        }

        private static string? GetUserName(IFtpConnection connection, FtpCommand command)
        {
            return GetUserCommandName(command) ?? connection.Features.Get<IAuthorizationInformationFeature>()?.FtpUser?.GetUserName();
        }
    }
}
