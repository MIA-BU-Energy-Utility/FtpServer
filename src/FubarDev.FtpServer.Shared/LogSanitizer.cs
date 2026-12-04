// <copyright file="LogSanitizer.cs" company="Fubar Development Junker">
// Copyright (c) Fubar Development Junker. All rights reserved.
// </copyright>

using System.Text;

namespace FubarDev.FtpServer
{
    /// <summary>
    /// Makes client-supplied text safe to write to a log.
    /// </summary>
    internal static class LogSanitizer
    {
        private const int MaxUserNameLength = 64;

        /// <summary>
        /// Returns a user name a client sent, safe to log: control characters (including line
        /// breaks, so a client can't forge log lines) are replaced with <c>?</c> and the name is
        /// capped at <see cref="MaxUserNameLength"/> characters.
        /// </summary>
        /// <param name="userName">The user name as the client sent it.</param>
        /// <returns>The sanitized user name, or <c>&lt;none&gt;</c> if there was none.</returns>
        public static string UserName(string? userName)
        {
            if (string.IsNullOrWhiteSpace(userName))
            {
                return "<none>";
            }

            var result = new StringBuilder();
            foreach (var ch in userName!)
            {
                if (result.Length == MaxUserNameLength)
                {
                    result.Append("...");
                    break;
                }

                result.Append(char.IsControl(ch) || ch == '\u2028' || ch == '\u2029' ? '?' : ch);
            }

            return result.ToString();
        }
    }
}
