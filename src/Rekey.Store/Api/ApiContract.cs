using System.Data.Common;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Rekey.Store;

/// <summary>The API can't be reached, refused this viewer, or doesn't fit it. An <see cref="InvalidOperationException"/>, so viewers show it like any other problem and go on trying.</summary>
public sealed class ApiException(string message, Exception? inner = null) : InvalidOperationException(message, inner);

/// <summary>What changes with a call besides its result.</summary>
/// <param name="Project">The project this window has loaded.</param>
/// <param name="Demo">This is the demo's system.</param>
public sealed record ApiState(string Project, string? NextUndo, string ProjectsFolder, bool Demo = false);

public sealed record ApiProblem(string Kind, string Message);

/// <summary>
/// How <see cref="IFindings"/> goes over HTTP: each method has a verb and an address there, see <see cref="ApiCall"/>. The answer is the result as JSON, or a file. Every call needs an API token.
/// </summary>
public static class ApiContract
{
    public const string Path = "/api/v1/";
    /// <summary>Which viewer window calls, for its own undo history.</summary>
    public const string SessionHeader = "X-Rekey-Session";
    /// <summary>The project that window shows, so a change never lands in another one.</summary>
    public const string ProjectHeader = "X-Rekey-Project";
    public const string VersionHeader = "X-Rekey-Version";
    /// <summary>The viewer's present step, so the API's work on a call shows up under it in Seq.</summary>
    public const string TraceHeader = "X-Rekey-Trace";
    public const string StateHeader = "X-Rekey-State";

    public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { IgnoreReadOnlyProperties = true, Converters = { new JsonStringEnumConverter() } };

    public static string Name(MethodInfo m) => m.Name.EndsWith("Async", StringComparison.Ordinal) ? m.Name[..^5] : m.Name;

    public static IReadOnlyDictionary<string, ApiCall> Calls { get; } =
        typeof(IFindings).GetMethods().Where(m => !m.IsSpecialName).Select(m => new ApiCall(m)).ToDictionary(c => c.Name, StringComparer.Ordinal);

    /// <summary>Follows from the calls and everything they carry, so a viewer of another version is told so instead of misreading an answer.</summary>
    public static string Version { get; } = MakeVersion();

    private static string MakeVersion()
    {
        var text = new StringBuilder();
        var seen = new HashSet<Type>();
        void Add(Type t)
        {
            if (t.IsArray) { Add(t.GetElementType()!); return; }
            foreach (var g in t.GetGenericArguments()) Add(g);
            if (t.Namespace != typeof(IFindings).Namespace || !seen.Add(t)) return;
            text.Append(t.Name).Append('{');
            if (t.IsEnum) text.AppendJoin(',', Enum.GetNames(t));
            var properties = t.GetProperties(BindingFlags.Public | BindingFlags.Instance).Where(p => p.CanWrite).OrderBy(p => p.Name, StringComparer.Ordinal).ToList();
            foreach (var p in properties) text.Append(p.Name).Append(':').Append(p.PropertyType).Append(';');
            text.Append('}');
            foreach (var p in properties) Add(p.PropertyType);
            foreach (var d in t.GetCustomAttributes<JsonDerivedTypeAttribute>(inherit: false)) { text.Append(d.TypeDiscriminator); Add(d.DerivedType); }
        }
        foreach (var c in Calls.Values.OrderBy(c => c.Name, StringComparer.Ordinal))
        {
            var m = c.Method;
            text.Append(c.Verb).Append(' ').Append(c.Address).Append(' ').Append(c.Name).Append('(').AppendJoin(',', m.GetParameters().Select(p => $"{p.ParameterType} {p.Name}")).Append(')').Append(m.ReturnType);
            foreach (var t in m.GetParameters().Select(p => p.ParameterType).Append(m.ReturnType)) Add(t);
        }
        Add(typeof(ApiState));
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text.ToString())))[..12];
    }

    /// <summary>What went wrong, for the viewer. Null for a fault in the program itself, whose text isn't for others.</summary>
    public static ApiProblem? Problem(Exception ex) => ex switch
    {
        KeyNotFoundException => new("notFound", ex.Message),
        ArgumentException => new("argument", ex.Message),
        InvalidDataException => new("data", ex.Message),
        DbException => new("database", $"The database can't be used right now: {ex.Message}"),
        InvalidOperationException or IOException or UnauthorizedAccessException => new("refused", ex.Message),
        JsonException => new("argument", "The call isn't valid JSON for this method."),
        _ => null,
    };

    /// <summary>The same kind of error as beside the database, so a viewer needn't know where the work is done.</summary>
    public static Exception Error(ApiProblem p) => p.Kind switch
    {
        "notFound" => new KeyNotFoundException(p.Message),
        "argument" => new ArgumentException(p.Message),
        "data" => new InvalidDataException(p.Message),
        "refused" => new InvalidOperationException(p.Message),
        _ => new ApiException(p.Message),
    };
}
