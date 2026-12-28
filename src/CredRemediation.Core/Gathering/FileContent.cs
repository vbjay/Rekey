using System.Text;

namespace CredRemediation.Core.Gathering;

/// <summary>Tells from a file's first bytes what it is, whatever its name says.</summary>
public static class FileContent
{
    /// <summary>Enough to tell. Most files on a computer are programs, and this is all that is read of those.</summary>
    public const int HeadBytes = 4096;

    /// <summary>Formats known by how they start, with what to call them.</summary>
    private static readonly (byte[] Start, string Name)[] Formats =
    [
        ([0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C], "7z archive"), ([.. "Rar!"u8, 0x1A, 0x07], "RAR archive"), ([0xFD, .. "7zXZ"u8, 0], "xz archive"), ([.. "BZh"u8], "bzip2 archive"),
        ([0x28, 0xB5, 0x2F, 0xFD], "Zstandard archive"), ([.. "MSCF"u8], "cabinet file"), ([.. "MSWIM"u8], "Windows image"), ([0xD0, 0xCF, 0x11, 0xE0], "Office or installer file (OLE)"),
        ([.. "%PDF-"u8], "PDF"),
    ];

    /// <summary>Whether this is an archive that can be opened. Many files are zip files under another name: .docx, .xlsx, .nupkg, .jar, .war.</summary>
    public static ArchiveKind? ArchiveOf(ReadOnlySpan<byte> head) =>
        head.StartsWith("PK\x03\x04"u8) || head.StartsWith("PK\x05\x06"u8) ? ArchiveKind.Zip
        : head.StartsWith((ReadOnlySpan<byte>)[0x1F, 0x8B, 8]) ? ArchiveKind.Gzip
        : head.Length >= 512 && head[257..].StartsWith("ustar"u8) ? ArchiveKind.Tar : null;

    /// <summary>A format that holds readable text, but that this program can't open. Null for anything else.</summary>
    public static string? Unopened(ReadOnlySpan<byte> head)
    {
        foreach (var (start, name) in Formats) if (head.StartsWith(start)) return name;
        return null;
    }

    /// <summary>True for text in any encoding: no zero bytes except those of UTF-16 and UTF-32, and hardly any control characters.</summary>
    public static bool IsText(ReadOnlySpan<byte> head)
    {
        var encoding = TextEncoding.Detect(head);
        if (encoding is UnicodeEncoding or UTF32Encoding) return true;
        var odd = 0;
        foreach (var b in head)
        {
            if (b == 0) return false;
            if (b < 32 && b is not ((byte)'\t' or (byte)'\n' or (byte)'\r' or 12 or 27)) odd++;
        }
        return odd <= head.Length / 50;
    }

    /// <summary>A log can have a run of zeros after a crash; a file that is mostly zeros isn't text after all.</summary>
    public static bool IsText(string text) => text.AsSpan().Count('\0') <= text.Length / 20;

    /// <summary>The start as text, for analyzers to recognize.</summary>
    public static string Start(ReadOnlySpan<byte> head) => TextEncoding.Detect(head).GetString(head).TrimStart('\uFEFF');
}
