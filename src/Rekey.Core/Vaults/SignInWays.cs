using System.Text.RegularExpressions;
using Rekey.Core.Analyzers;
using Rekey.Core.Models;

namespace Rekey.Core.Vaults;

/// <summary>A way for a server to get into a cloud that isn't a key in a file: a certificate, a role, a program that hands out logins, or a sign-in that is kept elsewhere.</summary>
/// <param name="Id">Stored with a finding.</param>
/// <param name="Name">To put in front of "of WEB01".</param>
/// <param name="Replace">What to do when the server was entered.</param>
/// <param name="ShownByKey">The key itself is usually found too. Then replacing that is enough.</param>
public sealed record SignInWay(string Id, string Cloud, string Name, string Replace, bool ShownByKey = false)
{
    /// <summary>What the content has when this is used, and for some only in files of this name.</summary>
    internal Regex? Text { get; init; }
    internal string? File { get; init; }
}

/// <summary>
/// Finds those. Only that they are there is noted: no value of them, and rekey never tries one. Where a key or token is in a file as well, that is a finding of its own, see
/// <see cref="CloudAccess"/>.
/// </summary>
public static class SignInWays
{
    private static Regex R(string pattern) => new(pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Multiline, TimeSpan.FromSeconds(5));
    /// <summary>What stands between a name and its value in JSON, XML, YAML, .env and code.</summary>
    private const string Is = @"[""']?\s*(?:[:=]\s*|,\s*|\s+value\s*=\s*)[""']?";

    public static readonly IReadOnlyList<SignInWay> All =
    [
        new("roles-anywhere", VaultServices.Aws, "IAM Roles Anywhere certificate", "Make a new private key and certificate for the server. Revoke the old certificate in IAM Roles Anywhere (import a revocation list), and revoke the role's active sessions in IAM.")
            { Text = R(@"aws_signing_helper|\brolesanywhere\b") },
        new("credential-process", VaultServices.Aws, "program that signs in to AWS (credential_process)", "Look at what that program signs in with, and replace that. Then revoke the active sessions of the role it uses.")
            { Text = R(@"^\s*credential_process\s*=(?!.*aws_signing_helper)") },
        new("web-identity", VaultServices.Aws, "AWS sign-in with the token of another identity provider", "End that identity's sessions at the provider (for Kubernetes: make a new service account), and revoke the role's active sessions in IAM.")
            { Text = R(@"\b(?:AWS_)?web_identity_token_file\s*[:=]") },
        new("aws-role", VaultServices.Aws, "AWS role of the server or container", "It has no key to replace. Revoke the role's active sessions in IAM, and take the role away until the server is clean.")
            { Text = R(@"^\s*credential_source\s*=|\bAWS_CONTAINER_(?:CREDENTIALS|AUTHORIZATION)_\w+\s*[:=]|\b(?:InstanceProfileAWSCredentials|InstanceProfileCredentialsProvider|InstanceMetadataCredentials)\b") },
        new("aws-hybrid", VaultServices.Aws, "registration with AWS Systems Manager (hybrid activation)", "Deregister the server in Systems Manager, register it again with a new activation, and revoke the active sessions of its role.")
            { Text = R(@"""ManagedInstanceID""\s*:\s*""mi-") },
        new("aws-sso", VaultServices.Aws, "sign-in through IAM Identity Center", "End the active sessions of the users who signed in on this server, in IAM Identity Center.", ShownByKey: true)
            { Text = R(@"^\s*sso_(?:start_url|session)\s*=") },
        new("aws-sdk-store", VaultServices.Aws, "AWS keys kept by the AWS tools for .NET and PowerShell", "They are encrypted for the Windows user, who can still use them. Make a new access key in IAM, and delete the old one.")
            { File = "registeredaccounts.json", Text = R(@"""AWSAccessKey""\s*:\s*""[^""]") },
        new("aws-login-file", VaultServices.Aws, "AWS login kept in a place of its own", "Look in the file that the setting names. Make a new access key in IAM, put it there, and delete the old one.", ShownByKey: true)
            { Text = LoginPlaces.Aws() },
        new("aws-environment", VaultServices.Aws, "AWS key given to a running program", "Find where the program gets it from, such as a container's settings. Make a new access key in IAM, put it there, and delete the old one.", ShownByKey: true)
            { File = "environ", Text = R(@"^AWS_SECRET_ACCESS_KEY=") },

        new("managed-identity", VaultServices.Azure, "Azure managed identity", "It has no key to replace. Take away what the identity may do in the vault until the server is clean.")
            { Text = R(@"\bManagedIdentityCredential\b|\bManagedIdentity(?:Client|Resource)Id\b|(?:credential|SourceType)" + Is + @"(?:managedidentity|SignedAssertionFromManagedIdentity)\b|\bActive Directory (?:Managed Identity|MSI)\b|\b(?:IDENTITY|MSI)_ENDPOINT\s*[:=]|\baz login\b.{0,80}\s(?:--identity|-i)\b") },
        new("azure-arc", VaultServices.Azure, "Azure Arc identity of the server", "Disconnect the server from Azure Arc (azcmagent disconnect), which deletes its identity, and connect it again when it is clean.")
            { File = "agentconfig.json", Text = R(@"""(?:vmId|resourceName|tenantId)""\s*:\s*""[^""]") },
        new("azure-certificate", VaultServices.Azure, "certificate of an Azure app registration", "Make a new private key and certificate, add it to the app registration, and delete the old one there.")
            { Text = R(@"\bAZURE_CLIENT_CERTIFICATE_PATH\s*[:=]|\bClientCertificates?""?\s*:\s*\[\s*\{|(?:azure|entra|key_?vault)\w*cert(?:ificate)?_?(?:thumbprint|path|name)" + Is + @"[^\s""'<]|\bClientCertificateCredential\b|\bRunAs=App;.{0,300}Certificate(?:Thumbprint|SubjectName)=") },
        new("azure-app", VaultServices.Azure, "secret of an Azure app registration, in a connection string", "Add a new client secret to the app registration, put it where the old one is, and delete the old one.")
            { Text = R(@"\bRunAs=App;.{0,300}AppKey=") },
        new("azure-federated", VaultServices.Azure, "Azure sign-in with the token of another identity provider", "Delete the federated credential of the app registration or identity, and make a new one after the server is clean (for Kubernetes: with a new service account).")
            { Text = R(@"\bAZURE_FEDERATED_TOKEN_FILE\s*[:=]|\bWorkloadIdentityCredential\b") },
        new("azure-cli", VaultServices.Azure, "sign-in of the Azure CLI", "Revoke the sessions of that account in Entra ID, then 'az logout' on the server. For a service principal, give it a new secret.", ShownByKey: true)
            { File = "azureprofile.json", Text = R(@"""user""\s*:\s*\{") },
        new("azure-powershell", VaultServices.Azure, "sign-in of Azure PowerShell", "Revoke the sessions of that account in Entra ID, then 'Disconnect-AzAccount' on the server.", ShownByKey: true)
            { File = "azurermcontext.json", Text = R(@"""Account""\s*:\s*\{") },
        new("azure-login-folder", VaultServices.Azure, "Azure CLI sign-in kept in a place of its own", "Revoke the sessions of that account in Entra ID, then 'az logout' on the server, with the same AZURE_CONFIG_DIR.", ShownByKey: true)
            { Text = R(@"\bAZURE_CONFIG_DIR\b[""'\])]*\s*[:=,\s]\s*[""']?[^\s""']") },
        new("azure-environment", VaultServices.Azure, "Azure client secret given to a running program", "Find where the program gets it from, such as a container's settings. Add a new client secret to the app registration, put it there, and delete the old one.", ShownByKey: true)
            { File = "environ", Text = R(@"^AZURE_CLIENT_SECRET=") },
    ];

    public static SignInWay? ById(string? id) => All.FirstOrDefault(w => w.Id == id);

    /// <summary>The words that at least one of the ways needs. Most files have none, and that is quick to see.</summary>
    private static readonly System.Buffers.SearchValues<string> Aws = System.Buffers.SearchValues.Create(["aws", "credential_", "web_identity", "InstanceMetadataCred", "InstanceProfileCred", "ManagedInstanceID", "sso_", "ProfilesLocation", "SharedCredentialsFile", "CredentialProfileStoreChain", "fromIni"], StringComparison.OrdinalIgnoreCase);
    private static readonly System.Buffers.SearchValues<string> Azure = System.Buffers.SearchValues.Create(["azure", "ManagedIdentity", "Active Directory M", "_ENDPOINT", "az login", "ClientCertificate", "entra", "vault", "RunAs=App", "WorkloadIdentity", "tenantId", "\"user\"", "\"Account\""], StringComparison.OrdinalIgnoreCase);

    internal static IEnumerable<(SignInWay Way, int Position)> In(string cloud, FileAnalysisContext file)
    {
        if (!file.Content.AsSpan().ContainsAny(cloud == VaultServices.Aws ? Aws : Azure)) yield break;
        var name = Path.GetFileName(file.FilePath.Replace('\\', '/')).ToLowerInvariant();
        // Documentation only talks about them.
        if (Path.GetExtension(name) is ".md" or ".html" or ".htm" or ".rst" or ".log") yield break;
        foreach (var way in All.Where(w => w.Cloud == cloud && (w.File is null || w.File == name)))
        {
            Match m;
            try { m = way.Text!.Match(file.Content); }
            catch (RegexMatchTimeoutException) { continue; }
            if (m.Success) yield return (way, m.Index);
        }
    }
}
