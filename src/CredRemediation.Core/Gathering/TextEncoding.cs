using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;

namespace CredRemediation.Core.Gathering;

/// <summary>
/// Finds out how a file's text is encoded: by its byte order mark, by the pattern of zero bytes in UTF-16 and UTF-32 without one, by what an XML or HTML file says itself,
/// and otherwise UTF-8, where bytes that aren't UTF-8 are read in the older encoding of the computer. Built in, because Windows servers have no 'file' command.
/// </summary>
public static partial class TextEncoding
{
    private const int SampleBytes = 64 * 1024;

    static TextEncoding() => Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);

    /// <summary>A reader for a file at its start.</summary>
    public static StreamReader Open(Stream file)
    {
        var sample = new byte[SampleBytes];
        var n = file.ReadAtLeast(sample, sample.Length, throwOnEndOfStream: false);
        if (file.CanSeek) file.Position = 0;
        else file = new RejoinedStream(sample.AsMemory(0, n), file);
        return new StreamReader(file, Detect(sample.AsSpan(0, n)), detectEncodingFromByteOrderMarks: true, SampleBytes);
    }

    /// <summary>The encoding of a text from its first bytes. A byte order mark isn't needed, but wins.</summary>
    public static Encoding Detect(ReadOnlySpan<byte> s)
    {
        if (s.StartsWith((ReadOnlySpan<byte>)[0xFF, 0xFE, 0, 0])) return new UTF32Encoding(false, true);
        if (s.StartsWith((ReadOnlySpan<byte>)[0, 0, 0xFE, 0xFF])) return new UTF32Encoding(true, true);
        if (s.StartsWith((ReadOnlySpan<byte>)[0xFF, 0xFE])) return Encoding.Unicode;
        if (s.StartsWith((ReadOnlySpan<byte>)[0xFE, 0xFF])) return Encoding.BigEndianUnicode;
        if (s.StartsWith((ReadOnlySpan<byte>)[0xEF, 0xBB, 0xBF])) return Lenient(Older());
        if (s.Contains((byte)0)) return Wide(s) ?? Lenient(Older());

        // Only the start can say so, and only when the text isn't UTF-8 after all.
        if (!IsUtf8(s))
        {
            var said = Declared().Match(Encoding.Latin1.GetString(s[..Math.Min(s.Length, 1024)]));
            if (said.Success)
                try { return Encoding.GetEncoding(said.Groups[1].Value) is { IsSingleByte: true } named ? Lenient(named) : Encoding.GetEncoding(said.Groups[1].Value); }
                catch (ArgumentException) { }
            // Japanese, Chinese and Korean Windows use more than one byte for a character, so bytes can't be taken one at a time.
            if (Older() is { IsSingleByte: false } older) return older;
        }
        return Lenient(Older());
    }

    /// <summary>UTF-16 or UTF-32 without a mark: in mostly Western text, the same bytes of each character are zero.</summary>
    private static Encoding? Wide(ReadOnlySpan<byte> s)
    {
        Span<int> zeros = stackalloc int[4];
        var n = s.Length / 4 * 4;
        if (n == 0) return null;
        for (var i = 0; i < n; i++) if (s[i] == 0) zeros[i % 4]++;
        var each = n / 4;
        bool Most(int z) => z > each * 0.6;
        bool Few(int z) => z <= each * 0.02;
        return (Most(zeros[0]), Most(zeros[1]), Most(zeros[2]), Most(zeros[3])) switch
        {
            (false, true, true, true) when Few(zeros[0]) => new UTF32Encoding(false, false),
            (true, true, true, false) when Few(zeros[3]) => new UTF32Encoding(true, false),
            (false, true, false, true) when Few(zeros[0]) && Few(zeros[2]) => new UnicodeEncoding(false, false),
            (true, false, true, false) when Few(zeros[1]) && Few(zeros[3]) => new UnicodeEncoding(true, false),
            _ => null, // not text
        };
    }

    private static bool IsUtf8(ReadOnlySpan<byte> s)
    {
        for (var cut = 0; cut < 4 && cut <= s.Length; cut++) // the sample can end inside a character
            if (System.Text.Unicode.Utf8.IsValid(s[..^cut])) return true;
        return false;
    }

    /// <summary>What programs on this computer write when they don't use Unicode ("ANSI"): Windows' own setting, or Western European elsewhere.</summary>
    private static Encoding Older()
    {
        try { return Encoding.GetEncoding(OperatingSystem.IsWindows() && GetACP() is not 65001 and var page ? (int)page : 1252); }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException) { return Encoding.Latin1; }
    }

    private static Encoding Lenient(Encoding older) => Encoding.GetEncoding("utf-8", EncoderFallback.ReplacementFallback, new OlderBytes(older.IsSingleByte ? older : Encoding.Latin1));

    /// <summary>Reads bytes that aren't UTF-8 in another encoding, so one stray character far into a large file doesn't matter.</summary>
    private sealed class OlderBytes(Encoding older) : DecoderFallback
    {
        public override int MaxCharCount => 4;
        public override DecoderFallbackBuffer CreateFallbackBuffer() => new Buffer(older);

        private sealed class Buffer(Encoding older) : DecoderFallbackBuffer
        {
            private string _text = "";
            private int _at;
            public override int Remaining => _text.Length - _at;
            public override bool Fallback(byte[] bytesUnknown, int index) { (_text, _at) = (older.GetString(bytesUnknown), 0); return _text.Length > 0; }
            public override char GetNextChar() => _at < _text.Length ? _text[_at++] : '\0';
            public override bool MovePrevious() { if (_at == 0) return false; _at--; return true; }
            public override void Reset() => (_text, _at) = ("", 0);
        }
    }

    [GeneratedRegex(@"(?:encoding|charset)\s*=\s*[""']?([A-Za-z0-9_.:-]{2,40})", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Declared();

    [DllImport("kernel32.dll")]
    private static extern uint GetACP();
}
