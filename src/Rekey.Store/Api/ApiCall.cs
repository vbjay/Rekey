using System.Globalization;
using System.Reflection;
using System.Text.Json;

namespace Rekey.Store;

/// <summary>The verbs of the API. GET reads what has an address; QUERY (RFC 10008) also only reads, but what it asks is in the body.</summary>
public static class Verb
{
    public const string Get = "GET", Query = "QUERY", Post = "POST", Put = "PUT", Patch = "PATCH", Delete = "DELETE";
}

/// <summary>Where a method of <see cref="IFindings"/> is in the API.</summary>
/// <param name="address">After <see cref="ApiContract.Path"/>, with parameters of the method as {name}.</param>
[AttributeUsage(AttributeTargets.Method)]
public sealed class CallAttribute(string verb, string address) : Attribute
{
    public string Verb => verb;
    public string Address => address;
}

public enum ArgumentPlace { None, Address, Query, Body }

/// <summary>One call: a verb and an address. A parameter is in the address if that names it. The others are a JSON object in the body, or in the query string where the body is a file or there is none.</summary>
public sealed class ApiCall
{
    private readonly string[] _parts;

    internal ApiCall(MethodInfo method)
    {
        var call = method.GetCustomAttribute<CallAttribute>() ?? throw new InvalidOperationException($"{method.Name} has no address.");
        (Method, Name, Verb, Address, _parts) = (method, ApiContract.Name(method), call.Verb, call.Address, call.Address.Split('/'));
        Parameters = method.GetParameters();
        IsUpload = Parameters.Any(p => p.ParameterType == typeof(Stream));
        HasBody = Parameters.Any(p => PlaceOf(p) == ArgumentPlace.Body);
    }

    public MethodInfo Method { get; }
    public string Name { get; }
    public string Verb { get; }
    public string Address { get; }
    public IReadOnlyList<ParameterInfo> Parameters { get; }
    /// <summary>Changes nothing.</summary>
    public bool OnlyReads => Verb is Store.Verb.Get or Store.Verb.Query;
    public bool IsUpload { get; }
    /// <summary>A JSON object.</summary>
    public bool HasBody { get; }

    public ArgumentPlace PlaceOf(ParameterInfo p) =>
        p.ParameterType == typeof(CancellationToken) || p.ParameterType == typeof(Stream) ? ArgumentPlace.None
        : _parts.Contains($"{{{p.Name}}}") ? ArgumentPlace.Address
        : IsUpload || Verb is Store.Verb.Get or Store.Verb.Delete ? ArgumentPlace.Query : ArgumentPlace.Body;

    /// <summary>The address with these arguments, for a request.</summary>
    public string AddressFor(object?[] args)
    {
        var given = Parameters.Zip(args).ToList();
        string Of(string name) => Escape(Text(given.First(x => x.First.Name == name).Second) ?? "");
        var query = given.Where(x => PlaceOf(x.First) == ArgumentPlace.Query && x.Second is not null).Select(x => $"{x.First.Name}={Uri.EscapeDataString(Text(x.Second)!)}").ToList();
        return ApiContract.Path.TrimStart('/') + string.Join('/', _parts.Select(p => p.StartsWith('{') ? Of(p[1..^1]) : p)) + (query.Count == 0 ? "" : "?" + string.Join('&', query));
    }

    // Addresses are tidied on the way: these would make it another one.
    private static string Escape(string text) => text is "." or ".." ? throw new ArgumentException($"'{text}' isn't a name.") : Uri.EscapeDataString(text);

    private static string? Text(object? value) => value is null ? null : Convert.ToString(value, CultureInfo.InvariantCulture);

    /// <summary>An argument from the address or query string.</summary>
    public static object? Read(ParameterInfo p, string? text) =>
        text is null || p.ParameterType == typeof(string) ? text
        : p.ParameterType == typeof(long) && long.TryParse(text, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var n) ? n
        : p.ParameterType == typeof(bool) ? bool.TryParse(text, out var yes) ? yes : throw new ArgumentException($"'{p.Name}' must be true or false.")
        : throw new ArgumentException($"'{p.Name}' must be a number.");

    /// <summary>The names and values in an address, if it is one of this call; otherwise null.</summary>
    /// <param name="parts">Of the address as it was sent, still escaped: a name can have a slash in it.</param>
    private Dictionary<string, string>? Match(string[] parts)
    {
        if (parts.Length != _parts.Length) return null;
        var values = new Dictionary<string, string>();
        for (var i = 0; i < parts.Length; i++)
            if (_parts[i].StartsWith('{')) values[_parts[i][1..^1]] = Uri.UnescapeDataString(parts[i]);
            else if (_parts[i] != parts[i]) return null;
        return values;
    }

    /// <summary>The calls at an address, one for each verb. None: there is no such address.</summary>
    public static IReadOnlyList<(ApiCall Call, IReadOnlyDictionary<string, string> Values)> At(string address)
    {
        if (!address.StartsWith(ApiContract.Path, StringComparison.Ordinal)) return [];
        var parts = address[ApiContract.Path.Length..].Split('/');
        return [.. ApiContract.Calls.Values.Select(c => (c, c.Match(parts))).Where(x => x.Item2 is not null).Select(x => (x.c, (IReadOnlyDictionary<string, string>)x.Item2!))];
    }
}
