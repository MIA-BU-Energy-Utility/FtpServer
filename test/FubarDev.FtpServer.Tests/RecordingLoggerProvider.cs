// <copyright file="RecordingLoggerProvider.cs" company="Fubar Development Junker">
// Copyright (c) Fubar Development Junker. All rights reserved.
// </copyright>

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;

using Microsoft.Extensions.Logging;

namespace FubarDev.FtpServer.Tests
{
    /// <summary>
    /// Captures every log entry so tests can assert on what was logged.
    /// </summary>
    internal sealed class RecordingLoggerProvider : ILoggerProvider
    {
        private readonly ConcurrentBag<LogEntry> _entries = new ConcurrentBag<LogEntry>();

        public List<LogEntry> Entries => new List<LogEntry>(_entries);

        public ILogger CreateLogger(string categoryName)
        {
            return new RecordingLogger(categoryName, _entries);
        }

        public void Dispose()
        {
        }

        public sealed class LogEntry
        {
            public LogEntry(string category, LogLevel level, string message)
            {
                Category = category;
                Level = level;
                Message = message;
            }

            public string Category { get; }

            public LogLevel Level { get; }

            public string Message { get; }
        }

        private sealed class RecordingLogger : ILogger
        {
            private readonly string _categoryName;
            private readonly ConcurrentBag<LogEntry> _entries;

            public RecordingLogger(string categoryName, ConcurrentBag<LogEntry> entries)
            {
                _categoryName = categoryName;
                _entries = entries;
            }

            public IDisposable BeginScope<TState>(TState state)
                where TState : notnull
            {
                return NullScope.Instance;
            }

            public bool IsEnabled(LogLevel logLevel)
            {
                return true;
            }

            public void Log<TState>(
                LogLevel logLevel,
                EventId eventId,
                TState state,
                Exception? exception,
                Func<TState, Exception?, string> formatter)
            {
                _entries.Add(new LogEntry(_categoryName, logLevel, formatter(state, exception)));
            }

            private sealed class NullScope : IDisposable
            {
                public static readonly NullScope Instance = new NullScope();

                public void Dispose()
                {
                }
            }
        }
    }
}
