// <copyright file="AuthTlsOptionsBindingTests.cs" company="Fubar Development Junker">
// Copyright (c) Fubar Development Junker. All rights reserved.
// </copyright>

using System.Collections.Generic;

using Microsoft.Extensions.Configuration;

using Xunit;

namespace FubarDev.FtpServer.Tests
{
    /// <summary>
    /// <see cref="AuthTlsOptions.RequireTlsForLogin"/> used to be a <see langword="bool"/>. A
    /// configuration written for it (<c>"RequireTlsForLogin": true</c>) must still bind to the
    /// same behavior: silently binding <c>true</c> to anything but
    /// <see cref="TlsRequirement.True"/> would turn TLS enforcement off without any error.
    /// </summary>
    public class AuthTlsOptionsBindingTests
    {
        [Theory]
        [InlineData("true", TlsRequirement.True)]
        [InlineData("True", TlsRequirement.True)]
        [InlineData("false", TlsRequirement.False)]
        [InlineData("False", TlsRequirement.False)]
        [InlineData("Warning", TlsRequirement.Warning)]
        [InlineData("warning", TlsRequirement.Warning)]
        public void RequireTlsForLogin_BindsFromConfiguration(string value, TlsRequirement expected)
        {
            var configuration = new ConfigurationBuilder()
               .AddInMemoryCollection(new Dictionary<string, string?> { ["RequireTlsForLogin"] = value })
               .Build();

            var options = new AuthTlsOptions();
            configuration.Bind(options);

            Assert.Equal(expected, options.RequireTlsForLogin);
        }
    }
}
