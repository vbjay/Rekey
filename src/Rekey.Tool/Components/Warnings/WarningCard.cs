using Rekey.Store;
using Microsoft.AspNetCore.Components;

namespace Rekey.Tool.Components.Warnings;

/// <summary>What a card can open in the page around it.</summary>
public sealed record WarningLinks(EventCallback<long> OpenCredential, EventCallback<string> OpenHost, EventCallback<string> AllowHost, EventCallback<string> OpenVault);

/// <summary>Base of every card: the page puts the frame around it, the card decides what is inside.</summary>
public abstract class WarningCard<T> : ComponentBase where T : ViewerWarning
{
    [Parameter, EditorRequired] public required ViewerWarning Warning { get; set; }
    [CascadingParameter] public WarningLinks? Links { get; set; }
    protected T Item => (T)Warning;
}

internal static class WarningCards
{
    /// <summary>Which component draws which kind of warning.</summary>
    public static readonly IReadOnlyDictionary<Type, Type> ByWarning = new Dictionary<Type, Type>
    {
        [typeof(HeldUploadWarning)] = typeof(HeldUploadCard),
        [typeof(StillInUseWarning)] = typeof(StillInUseCard),
        [typeof(ScanErrorsWarning)] = typeof(ScanErrorsCard),
        [typeof(LimitedScanWarning)] = typeof(LimitedScanCard),
        [typeof(AddressWarning)] = typeof(AddressCard),
        [typeof(WithinReachWarning)] = typeof(WithinReachCard),
        [typeof(CloudAccessWarning)] = typeof(CloudAccessCard),
        [typeof(VaultWarning)] = typeof(VaultWarningCard),
    };
}
