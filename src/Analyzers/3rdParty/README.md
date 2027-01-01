# Your own analyzers

An analyzer finds credentials in one kind of file. Rekey has some for common files. Make one here for a file that only your software uses.

| Project | What it is |
| --- | --- |
| `Acme.Analyzers` | An example. `AcmeLoginAnalyzer` reads `*.acmelogin`, a made-up kind of file with a login on each line. |
| `Acme.Analyzers.Tests` | Its tests, with made-up passwords. |
| `AzureVaults` | Ready to use. Finds the names of Azure Key Vaults, and of secrets in them, and how a server gets into Azure. |
| `AwsVaults` | Ready to use. Finds the names of secrets in AWS Secrets Manager and Parameter Store, and how a server gets into AWS. |
| `AzureVaults.Tests`, `AwsVaults.Tests` | Their tests. |

`AzureVaults` and `AwsVaults` only read names in files. They never contact a cloud. Someone can then [look up in a viewer](../../../docs/docker.md#secrets-in-cloud-vaults) when such a secret was last changed.

## See it work first

In Rekey's source folder, on Linux or in WSL with Docker:

```sh
bash scripts/demo.sh --analyzers
```

This builds the projects here as they are and runs the [demo](../../../docs/docker.md#try-it-with-made-up-credentials) with them, on made-up servers. Look in the viewers for what is in `sync/nightly.acmelogin`, `cloud/azure-settings.json` and `cloud/aws.env`: without `--analyzers` nothing is found in those files. It also works with your own version, to see that it builds and loads.

## Make one

1. Rename both projects (folder and `.csproj`) to a name of your own. The project's name is what the viewers show. Names that start with `Rekey.` are refused.
2. Change `AcmeLoginAnalyzer.cs`, or add classes beside it. Each public class that implements `IFileAnalyzer` is an analyzer:
   * `Name`: short, and different from every other analyzer's. It is stored with each finding.
   * `CanAnalyze(path)`: whether this file is yours, by its name. It is asked for every file, so keep it quick.
   * `Folders`: where such files usually are, if that isn't beside a website or service. See [below](#folders-to-scan). You can leave it out.
   * `Analyze(context)`: gives a `Finding` for each credential in `context.Content`.
   * `RunsAlongside`: set it to true when you look for something else in files that Rekey's own analyzers read too. Yours is then asked about every text file and only adds to what they find. `AzureVaults` does this.
3. Change the tests. Use only made-up passwords.

**Tests always run.** When you add a project, its tests run first, and it isn't added when one fails. In Rekey's source folder `dotnet test` runs those of every project listed in `Rekey.slnx`; add yours there too.

More projects can go beside these, each in a folder of its own. The tests of `Your.Analyzers` are in `Your.Analyzers.Tests`, and run before it is added.

**What makes a good finding**

* `Location` says where in the file, and stays the same when the password changes. That is how Rekey sees that a password was changed.
* `Scope` tells credentials with the same password apart, such as one password for two logins.
* `Value` is the secret. It stays in the gatherer's memory; a bundle gets only its hash.
* `FindingKeys.Line` in `Metadata` lets a remediation script put in a new password. Without it, the script says to do that by hand.
* For settings with a name and a value, `FindingFactory.FromSetting` does all this, and recognizes connection strings and known kinds of keys.

### Folders to scan

The gatherer only looks in [certain places](../../../README.md#where-it-looks). Name the folders of your software, and every gatherer with your analyzer scans those too. Nobody has to add them by hand:

```csharp
public IEnumerable<string> Folders => [@"C:\ProgramData\Acme", "/etc/acme", "~/.acme"];
```

* **Name those of every system.** A computer skips the ones it doesn't have. `C:\...` is for Windows and `/etc/...` for Linux.
* **`~/` is the home folder of every user**, on Windows too: `~/AppData/Roaming/Acme`. To reach those of others, the gatherer has to run as administrator or root.
* **Everything below a folder is scanned, by all analyzers**, so name the smallest one that has your files. A whole drive or home folder, a network folder or a wildcard is refused.
* It is ordinary code that runs on the scanned computer, so it can also look up where your software is installed. If it fails, the scan goes on without these folders, and the bundle says so.
* **`--root` replaces them**, as it does all the usual places. So does `--analyzer` when it leaves yours out.

`AwsVaults` and `AzureVaults` do this for the files where the AWS and Azure CLI keep their sign-ins. A single file can be named too.

### When a file names another file or folder

Call `context.ScanToo(path)`, and the gatherer puts it in its queue:

```csharp
context.ScanToo("../shared/logins.acmelogin"); // starts at this file's folder; a full path works too
```

* **A file is read by every analyzer that takes such files, a folder with everything below it.** They can be anywhere on the computer.
* **Each is scanned once**, so don't check whether it was scanned before. It doesn't matter how many files name it, or that they name each other.
* **`sameKind: true`** gives a file to your analyzer whatever it is called. Use it when a part of the settings was put in a file of its own, as `configSource` does in a `web.config`.
* Findings in that file say which one led to it. You don't have to.
* Places on other computers are refused, and so are folders such as a whole drive. With `--no-follow-links`, and for files in archives, the call does nothing.

`rekey-scan --list-analyzers` shows the folders each analyzer adds, and the viewers show with each host which folders were scanned.

### Logging

Use `context.Log`, a [Serilog](https://serilog.net) logger:

```csharp
context.Log.Information("{User} at {Server} has no password", user, server);
```

The gatherer shows it. From level Information up it also goes into the bundle, and the intake sends it to Seq. It already says which analyzer and file it is about. Don't log secrets; those found in the file are masked anyway.

**When a file is broken**, throw a `FormatException`. The gatherer notes it and goes on. Don't quote the file in the message.

## Build it

With Docker, in Rekey's source folder. No .NET is needed on the computer:

```sh
scripts/docker-up.sh --analyzers
```

Then open **Get gatherer** > **Extra analyzers** in a viewer and press **build and add** beside your project. That runs its tests, builds the DLL and adds it. Build the gatherer again. See [docs/docker.md](../../../docs/docker.md#your-own-analyzers).

Without Docker, with the .NET 10 SDK, the viewers do the same when `rekey` runs from this source tree. Or on the command line:

```sh
dotnet test src/Analyzers/3rdParty/Acme.Analyzers.Tests
rekey analyzers add src/Analyzers/3rdParty/Acme.Analyzers --dir <setup folder>
rekey build-gatherer --dir <setup folder>
```

**Add only code you trust.** It runs on every scanned computer with the gatherer's rights, usually administrator.
