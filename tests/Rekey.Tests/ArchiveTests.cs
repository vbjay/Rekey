using System.Buffers.Binary;
using System.Diagnostics;
using System.Formats.Tar;
using System.IO.Compression;
using System.Text;
using Rekey.Core.Gathering;
using Rekey.Core.Models;

namespace Rekey.Tests;

/// <summary>Makes archives and scans them.</summary>
public abstract class ArchiveRun
{
    protected static readonly string Key = "ghp_" + "Ab3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1dE3fG5";
    protected const string Config = "<configuration><appSettings file=\"/etc/hostname\"><add key=\"DbPassword\" value=\"FakePw-1\" /></appSettings></configuration>";

    protected static byte[] Zip(params (string Name, byte[] Content)[] files)
    {
        var all = new MemoryStream();
        using (var zip = new ZipArchive(all, ZipArchiveMode.Create, leaveOpen: true))
            foreach (var (name, content) in files)
                using (var s = zip.CreateEntry(name).Open()) s.Write(content);
        return all.ToArray();
    }

    protected static byte[] Gzip(byte[] content)
    {
        var all = new MemoryStream();
        using (var gz = new GZipStream(all, CompressionLevel.Fastest)) gz.Write(content);
        return all.ToArray();
    }

    protected static byte[] Tar(TarEntryFormat format, params (string Name, byte[] Content)[] files)
    {
        var all = new MemoryStream();
        using (var tar = new TarWriter(all, format, leaveOpen: true))
            foreach (var (name, content) in files)
            {
                TarEntry e = format switch { TarEntryFormat.Gnu => new GnuTarEntry(TarEntryType.RegularFile, name), TarEntryFormat.Ustar => new UstarTarEntry(TarEntryType.RegularFile, name), _ => new PaxTarEntry(TarEntryType.RegularFile, name) };
                e.DataStream = new MemoryStream(content);
                tar.WriteEntry(e);
            }
        return all.ToArray();
    }

    protected static byte[] T(string s) => Encoding.UTF8.GetBytes(s);

    protected static async Task<GatherBundle> Scan(string name, byte[] content, int depth = 4, long megabytes = 1024, int files = 100_000)
    {
        using var dir = new TempDir();
        await File.WriteAllBytesAsync(dir.File(name), content);
        var b = await new ConfigScanner(TestHelpers.Analyzers()).ScanAsync(new ScanOptions
        {
            Roots = [dir.Path], ResolveDns = false, UserSecretsCli = UserSecretsCliMode.Off, ArchiveDepth = depth, ArchiveBytes = megabytes * 1024 * 1024, ArchiveEntries = files,
        });
        Assert.Equal([name], Directory.EnumerateFileSystemEntries(dir.Path).Select(Path.GetFileName)); // nothing is unpacked to the disk
        return b;
    }

    protected static async Task<(GatherBundle, double Seconds, long MegabytesOfMemory)> Measured(Func<Task<GatherBundle>> scan)
    {
        GC.Collect();
        var (before, peak) = (GC.GetTotalMemory(true), 0L);
        using var stop = new CancellationTokenSource();
        var watch = Task.Run(async () => { while (!stop.IsCancellationRequested) { peak = Math.Max(peak, GC.GetTotalMemory(false) - before); await Task.Delay(20); } });
        var t = Stopwatch.StartNew();
        var b = await scan();
        await stop.CancelAsync();
        await watch;
        return (b, t.Elapsed.TotalSeconds, peak / 1048576);
    }
}

/// <summary>Archives are searched like folders.</summary>
public class ArchiveTests : ArchiveRun
{
    private static string In(Finding f) => f.FilePath[(f.FilePath.IndexOf("!/") + 2)..];

    public static TheoryData<string, byte[]> Kinds()
    {
        var files = new[] { ("app/web.config", T(Config)), ("app/notes", T($"key {Key}")), ("app/x.dll", new byte[9000]) };
        var longName = string.Join('/', Enumerable.Repeat("a-folder-with-a-name", 9)) + "/web.config";
        return new()
        {
            { "a.zip", Zip(files) }, { "a.docx", Zip(files) }, { "no-extension", Zip(files) },
            { "a.tar", Tar(TarEntryFormat.Pax, files) }, { "a.tgz", Gzip(Tar(TarEntryFormat.Gnu, files)) }, { "a.tar.gz", Gzip(Tar(TarEntryFormat.Ustar, files)) },
            { "long-pax.tar", Tar(TarEntryFormat.Pax, (longName, T(Config)), ("n", T(Key))) }, { "long-gnu.tar", Tar(TarEntryFormat.Gnu, (longName, T(Config)), ("n", T(Key))) },
            { "inside.zip", Zip(("one.zip", Zip(files))) }, { "mixed.zip", Zip(("two.tar.gz", Gzip(Tar(TarEntryFormat.Pax, files)))) },
        };
    }

    [Theory, MemberData(nameof(Kinds))]
    public async Task Files_inside_are_searched_like_any_other(string name, byte[] content)
    {
        var b = await Scan(name, content);
        Assert.Empty(b.Errors);
        var config = b.Findings.Single(f => f.Value == "FakePw-1");
        Assert.Equal("web.config", config.Analyzer);
        Assert.EndsWith("/web.config", config.FilePath);
        Assert.Contains($"{name}!/", config.FilePath);
        Assert.Equal("archive", config.Metadata[FindingKeys.Inside]);
        Assert.Single(b.Findings, f => f.Value == Key);
        Assert.Equal(2, b.Findings.Count);
        // The file that the web.config names is one on another computer, not this one's.
        Assert.DoesNotContain(b.Files, f => f.Path.Contains("hostname"));
    }

    [Fact]
    public async Task A_compressed_log_keeps_its_name_and_a_large_one_is_read_in_pieces()
    {
        Assert.EndsWith("app.log.1.gz!/app.log.1", Assert.Single((await Scan("app.log.1.gz", Gzip(T($"x {Key}")))).Findings).FilePath);
        var large = T(string.Concat(Enumerable.Repeat("2026-01-01 nothing to see in this line\n", 300_000)) + Key);
        Assert.Equal("300001", Assert.Single((await Scan("a.zip", Zip(("large.log", large)))).Findings).Metadata[FindingKeys.Line]);
    }

    [Fact]
    public async Task A_template_of_a_settings_file_is_searched_as_text()
    {
        var b = await Scan("a.nupkg", Zip(("content/appsettings.json", T($"{{ //#if (Auth)\n #endif \"Key\": \"{Key}\""))));
        Assert.Equal("text", Assert.Single(b.Findings).Analyzer);
        Assert.Empty(b.Errors);
    }

    [Fact]
    public async Task Names_in_an_archive_are_only_text()
    {
        var b = await Scan("a.zip", Zip(("../../../../tmp/evil\n[x].txt", T(Key)), ("C:\\windows\\x", T("password: FakePw-22")), (new string('n', 3000), T("password: FakePw-33")), ("node_modules/x", T("password: FakePw-44"))));
        Assert.Equal(3, b.Findings.Count);
        Assert.All(b.Findings, f => Assert.True(f.FilePath.Length < 800 && !f.FilePath.Any(char.IsControl)));
        Assert.Contains("C:/windows/x", b.Findings.Select(In));
        Assert.Equal(1, b.Metadata!["skipped"]!["total"]!.GetValue<long>());
    }

    [Fact]
    public async Task Archives_are_opened_only_so_deep_and_not_at_all_when_turned_off()
    {
        var zip = Zip(("x.txt", T(Key)));
        for (var i = 0; i < 6; i++) zip = Zip(("inner.zip", zip), ("beside.txt", T($"password: FakePw-{i}x")));
        var b = await Scan("a.zip", zip, depth: 3);
        Assert.Equal(3, b.Findings.Count);
        Assert.Contains("too many archives inside each other", Assert.Single(b.Errors).Message);

        var off = await Scan("a.zip", zip, depth: 0);
        Assert.Empty(off.Findings);
        Assert.Equal(SkippedFiles.Archive, off.Metadata!["skipped"]!["kinds"]![0]!["why"]!.GetValue<string>());
    }

    [Fact]
    public async Task What_an_archive_says_about_sizes_is_not_believed()
    {
        // Zip files that say their file has 10 bytes, or 4 GB.
        foreach (var says in new[] { 10u, 0xFFFFFFF0u })
        {
            var zip = Zip(("a.txt", T($"{new string('x', 5000)} {Key}")));
            var list = zip.AsSpan().LastIndexOf("PK\x01\x02"u8);
            BinaryPrimitives.WriteUInt32LittleEndian(zip.AsSpan(list + 24), says);
            var b = await Scan("a.zip", zip);
            Assert.Equal(says == 10 ? 0 : 1, b.Findings.Count); // .NET gives no more than the archive says
        }
        // Tar headers that ask for 8 GB: a file, a name and attributes.
        foreach (var type in "0Lx")
        {
            var header = new byte[1024];
            T("a.txt").CopyTo(header, 0);
            T("77777777777").CopyTo(header, 124);
            T("00000000000").CopyTo(header, 136);
            header[156] = (byte)type;
            "ustar\000"u8.CopyTo(header.AsSpan(257));
            var sum = header.Take(512).Sum(x => x) + 8 * ' ';
            T(Convert.ToString(sum, 8).PadLeft(6, '0')).CopyTo(header, 148);
            header[155] = (byte)' ';
            var (b, _, memory) = await Measured(() => Scan("a.tar", header));
            Assert.Contains("damaged", Assert.Single(b.Errors).Message);
            Assert.True(memory < 200, $"{memory} MB");
        }
    }

    [Fact]
    public async Task What_cannot_be_opened_is_reported_once_and_the_rest_is_searched()
    {
        var zip = Zip(("a.txt", T("password: FakePw-11")), ("b.txt", T("password: FakePw-22")), ("c.txt", T($"password: {Key}")));
        // Mark the first two as encrypted, in the list of files and before their content.
        for (int at = 0, n = 0; n < 2 && (at = zip.AsSpan(at).IndexOf("PK\x01\x02"u8) is >= 0 and var i ? at + i : -1) >= 0; at += 4, n++) zip[at + 8] |= 1;
        var b = await Scan("a.zip", zip);
        Assert.Equal(Key, Assert.Single(b.Findings).Value);
        Assert.Matches("^2 file.*password-protected.*a\\.txt$", Assert.Single(b.Errors).Message);

        var cut = Zip(("a.txt", T(Key)));
        Assert.Contains("damaged", Assert.Single((await Scan("a.zip", cut[..^30])).Errors).Message);
        Assert.Contains("damaged", Assert.Single((await Scan("a.gz", [.. Gzip(T(Key))[..12], 1, 2, 3, 4, 5, 6, 7, 8, 9])).Errors).Message);
        var b2 = await Scan("outer.zip", Zip(("bad.zip", cut[..^30]), ("good.txt", T(Key))));
        Assert.Single(b2.Findings);
        Assert.Single(b2.Errors);
    }

    [Fact]
    public async Task Damage_at_any_place_stops_only_that_archive()
    {
        var files = new[] { ("a/web.config", T(Config)), ("b.gz", Gzip(T("password: FakePw-22"))), ("c.zip", Zip(("d", T("password: FakePw-33")))) };
        var random = new Random(1);
        foreach (var good in new[] { Zip(files), Tar(TarEntryFormat.Pax, files), Tar(TarEntryFormat.Gnu, files), Gzip(Tar(TarEntryFormat.Ustar, files)) })
        {
            using var dir = new TempDir();
            for (var i = 0; i < 150; i++)
            {
                var bad = (byte[])good.Clone();
                for (var n = 0; n < 4; n++) bad[random.Next(4, bad.Length)] = (byte)random.Next(256);
                await File.WriteAllBytesAsync(dir.File($"{i}"), i % 3 == 0 ? bad[..random.Next(300, bad.Length)] : bad);
            }
            await File.WriteAllTextAsync(dir.File("last.txt"), Key);
            var b = await new ConfigScanner(TestHelpers.Analyzers()).ScanAsync(new ScanOptions { Roots = [dir.Path], ResolveDns = false, UserSecretsCli = UserSecretsCliMode.Off });
            Assert.Single(b.Findings, f => f.Value == Key);
        }
    }
}

/// <summary>An archive made to exhaust the computer is stopped and reported.</summary>
[Collection("environment")] // it measures the memory of the whole process, so nothing else runs meanwhile
public class ArchiveLimitTests : ArchiveRun
{
    /// <summary>Much that takes little when compressed.</summary>
    private static byte[] Repeated(string line, long bytes)
    {
        var all = new MemoryStream();
        using (var gz = new GZipStream(all, CompressionLevel.Optimal, leaveOpen: true))
        {
            var block = T(string.Concat(Enumerable.Repeat(line, 1024 * 1024 / line.Length)));
            for (long n = 0; n < bytes; n += block.Length) gz.Write(block);
        }
        return all.ToArray();
    }

    [Theory]
    [InlineData("a", 50)] // one endless line
    [InlineData("password = \"x", 10)]
    [InlineData("nothing to see here\n", 10)]
    public async Task One_that_unpacks_to_very_much_is_stopped(string line, int limit)
    {
        var bomb = Repeated(line, 1L << 30);
        var (b, seconds, memory) = await Measured(() => Scan("a.gz", bomb, megabytes: limit));
        Assert.Contains($"unpacks to more than {limit} MB", Assert.Single(b.Errors).Message);
        Assert.True(seconds < 90 && memory < 700, $"{seconds:0} s, {memory} MB");
    }

    [Fact]
    public async Task The_limit_is_for_all_archives_inside_together()
    {
        var part = Repeated("nothing to see here\n", 4 << 20);
        var b = await Scan("a.zip", Zip([.. Enumerable.Range(0, 50).Select(i => ($"{i}.gz", part))]), megabytes: 10);
        Assert.Contains("unpacks to more than 10 MB", Assert.Single(b.Errors).Message);
        // Zeros aren't text, so nothing of them is unpacked but the start.
        Assert.Empty((await Scan("a.zip", Zip([.. Enumerable.Range(0, 50).Select(i => ($"{i}.bin", new byte[1 << 20]))]), megabytes: 10)).Errors);
    }

    [Fact]
    public async Task One_with_very_many_files_is_stopped()
    {
        var all = new MemoryStream();
        using (var zip = new ZipArchive(all, ZipArchiveMode.Create, leaveOpen: true)) for (var i = 0; i < 60_000; i++) zip.CreateEntry($"f{i}");
        Assert.Contains("more than 1000 files", Assert.Single((await Scan("a.zip", all.ToArray(), files: 1000)).Errors).Message);
        Assert.Empty((await Scan("a.zip", all.ToArray())).Errors);
        Assert.Contains("more than 10 files", Assert.Single((await Scan("a.tar", Tar(TarEntryFormat.Ustar, [.. Enumerable.Range(0, 30).Select(i => ($"f{i}", T("x")))]), files: 10)).Errors).Message);
    }
}
