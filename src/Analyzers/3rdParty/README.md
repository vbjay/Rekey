# Your own analyzers

An analyzer finds credentials in one kind of file. Rekey has some for common files. Make one here for a file that only your software uses.

| Project | What it is |
| --- | --- |
| `Acme.Analyzers` | An example. `AcmeLoginAnalyzer` reads `*.acmelogin`, a made-up kind of file with a login on each line. |
| `Acme.Analyzers.Tests` | Its tests, with made-up passwords. |

## See it work first

In Rekey's source folder, on Linux or in WSL with Docker:

```sh
bash scripts/demo.sh --analyzers
```

This builds the example as it is and runs the [demo](../../../docs/docker.md#try-it-with-made-up-credentials) with it, on made-up servers. Look in the viewers for the login in `sync/nightly.acmelogin`: only the example finds it. It also works with your own version of it, to see that it builds and loads.

## Make one

1. Rename both projects (folder and `.csproj`) to a name of your own. The project's name is what the viewers show. Names that start with `Rekey.` are refused.
2. Change `AcmeLoginAnalyzer.cs`, or add classes beside it. Each public class that implements `IFileAnalyzer` is an analyzer:
   * `Name`: short, and different from every other analyzer's. It is stored with each finding.
   * `CanAnalyze(path)`: whether this file is yours, by its name. It is asked for every file, so keep it quick.
   * `Analyze(context)`: gives a `Finding` for each credential in `context.Content`.
3. Change the tests. Use only made-up passwords.

More projects can go beside these, each in a folder of its own. The tests of `Your.Analyzers` are in `Your.Analyzers.Tests`, and run before it is added.

**What makes a good finding**

* `Location` says where in the file, and stays the same when the password changes. That is how Rekey sees that a password was changed.
* `Scope` tells credentials with the same password apart, such as one password for two logins.
* `Value` is the secret. It stays in the gatherer's memory; a bundle gets only its hash.
* `FindingKeys.Line` in `Metadata` lets a remediation script put in a new password. Without it, the script says to do that by hand.
* For settings with a name and a value, `FindingFactory.FromSetting` does all this, and recognizes connection strings and known kinds of keys.

**Logging.** Use `context.Log`, a [Serilog](https://serilog.net) logger:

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
