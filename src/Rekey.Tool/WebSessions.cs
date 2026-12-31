using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using Rekey.Core.Logging;

namespace Rekey.Tool;

/// <summary>
/// The browsers that a link let in to the web viewer. Each has a token of its own in its cookie, which stops working when nobody has used that browser's pages for a while:
/// a tab that was left open, or a copied cookie, isn't a way in for ever. Only what a person does counts, not what the pages do by themselves.
/// </summary>
internal sealed class WebSessions(KnownSecrets? secrets, TimeProvider? clock = null, TimeSpan? idle = null)
{
    public static readonly TimeSpan Idle = TimeSpan.FromHours(1);

    private readonly TimeProvider _clock = clock ?? TimeProvider.System;
    private readonly TimeSpan _idle = idle ?? Idle;
    private readonly ConcurrentDictionary<string, Session> _open = new(StringComparer.Ordinal); // by the token's hash, so looking one up says nothing about it

    internal sealed class Session
    {
        private readonly CancellationTokenSource _end = new();
        internal DateTimeOffset Used;
        internal ITimer? Timer;
        /// <summary>Set when it ends. Closes the connections of its pages.</summary>
        public CancellationToken Ended => _end.Token;
        internal void End() { Timer?.Dispose(); _end.Cancel(); }
    }

    /// <summary>A new session. Returns what its cookie holds.</summary>
    public (string Token, Session Session) Open()
    {
        var (token, session) = (WebUiHost.NewToken(), new Session { Used = _clock.GetUtcNow() });
        secrets?.Add(token);
        _open[Key(token)] = session;
        session.Timer = _clock.CreateTimer(_ => EndUnused(token), null, _idle, _idle / 4);
        return (token, session);
    }

    public Session? Find(string? token) => token is not null && _open.TryGetValue(Key(token), out var s) && !EndUnused(token) ? s : null;

    /// <summary>Someone is there.</summary>
    public void Use(Session session) => session.Used = _clock.GetUtcNow();

    private bool EndUnused(string token)
    {
        if (!_open.TryGetValue(Key(token), out var s)) return true;
        if (_clock.GetUtcNow() - s.Used < _idle) return false;
        if (_open.TryRemove(Key(token), out _)) s.End();
        return true;
    }

    private static string Key(string token) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token)));
}
