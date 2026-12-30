using System.Runtime.InteropServices;

namespace Rekey.Core;

/// <summary>
/// When a program crashes, the system can save its memory to a file. The gatherer's holds the secrets it is looking at, and the others' hold keys,
/// so Rekey's programs ask for no such file.
/// </summary>
public static class CrashDumps
{
    private const int PR_SET_DUMPABLE = 4;
    private const uint SEM_FAILCRITICALERRORS = 1, SEM_NOGPFAULTERRORBOX = 2;

    [DllImport("libc")]
    private static extern int prctl(int option, nuint a, nuint b, nuint c, nuint d);

    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern uint SetErrorMode(uint mode);

    /// <summary>For this process only; one that it starts decides for itself. A computer that is set to save dumps of every program may still do so.</summary>
    public static void Off()
    {
        try
        {
            if (OperatingSystem.IsWindows()) SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
            else if (OperatingSystem.IsLinux()) prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException) { } // no reason not to run
    }
}
