# syntax=docker/dockerfile:1.7
# Builds both programs from source. Targets:
#   intake   - credrem (the main tool; runs 'serve' in docker compose, also 'setup' and every other command)
#   gatherer - credgather (Linux container; on Windows/IIS servers use the single-file .exe instead, see README)
#   desktop  - credrem-desktop for Linux and WSL, as one file to copy out (scripts/desktop-wsl.sh does)
#
# Behind a TLS-inspecting proxy, pass its CA so 'dotnet restore' can reach NuGet:
#   docker build --secret id=extra_ca,src=proxy-ca.crt ...

FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
ENV DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
RUN --mount=type=secret,id=extra_ca,required=false \
    if [ -f /run/secrets/extra_ca ]; then cp /run/secrets/extra_ca /usr/local/share/ca-certificates/extra-ca.crt && update-ca-certificates; fi
WORKDIR /src
COPY Directory.Build.props CredentialRemediation.slnx docker-compose.yml ./
COPY src/ src/
RUN dotnet restore src/CredRemediation.Tool/CredRemediation.Tool.csproj \
 && dotnet restore src/CredRemediation.Gatherer/CredRemediation.Gatherer.csproj
RUN dotnet publish src/CredRemediation.Tool/CredRemediation.Tool.csproj -c Release -o /out/credrem --no-restore \
 && dotnet publish src/CredRemediation.Gatherer/CredRemediation.Gatherer.csproj -c Release -o /out/credgather --no-restore

# Everything the intake needs to build gatherers without internet access: the gatherer's source, and every package a build uses.
# Publishing once per system, with the same options as GathererBuilder.cs, is what fetches the packages.
FROM build AS gatherer-kit
WORKDIR /kit/src
COPY Directory.Build.props CredentialRemediation.slnx ./
COPY src/CredRemediation.Core/ src/CredRemediation.Core/
COPY src/CredRemediation.Analyzers.AppSettings/ src/CredRemediation.Analyzers.AppSettings/
COPY src/CredRemediation.Analyzers.KeyValue/ src/CredRemediation.Analyzers.KeyValue/
COPY src/CredRemediation.Analyzers.LoginFiles/ src/CredRemediation.Analyzers.LoginFiles/
COPY src/CredRemediation.Analyzers.PlainText/ src/CredRemediation.Analyzers.PlainText/
COPY src/CredRemediation.Analyzers.Scripts/ src/CredRemediation.Analyzers.Scripts/
COPY src/CredRemediation.Analyzers.Sql/ src/CredRemediation.Analyzers.Sql/
COPY src/CredRemediation.Analyzers.UserSecrets/ src/CredRemediation.Analyzers.UserSecrets/
COPY src/CredRemediation.Analyzers.WebConfig/ src/CredRemediation.Analyzers.WebConfig/
COPY src/CredRemediation.Analyzers.WebCode/ src/CredRemediation.Analyzers.WebCode/
COPY src/CredRemediation.Analyzers.XmlFiles/ src/CredRemediation.Analyzers.XmlFiles/
COPY src/CredRemediation.Analyzers.Yaml/ src/CredRemediation.Analyzers.Yaml/
COPY src/CredRemediation.Gatherer/ src/CredRemediation.Gatherer/
RUN cp -r /kit/src /tmp/warm && cd /tmp/warm && for rid in win-x64 linux-x64; do \
      NUGET_PACKAGES=/kit/packages dotnet publish src/CredRemediation.Gatherer/CredRemediation.Gatherer.csproj -c Release -r $rid --self-contained \
        -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:DebugType=none -o /tmp/out/$rid || exit 1; \
    done && chmod -R a+rX /kit

# The .NET 10 SDK rather than the smaller runtime image: "Get gatherer" and 'credrem setup' compile a credgather with its config inside.
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS intake
LABEL org.opencontainers.image.title="credrem intake" \
      org.opencontainers.image.description="Decrypts credgather bundles and tracks credential rotation"
WORKDIR /app
COPY --from=build /out/credrem/ ./
COPY --from=gatherer-kit /kit/ /kit/
COPY docker/first-run.sh ./
COPY --chmod=755 docker/get-viewer.sh /usr/local/bin/get-viewer
# The container's own disk is read-only: builds work on a copy in /tmp.
ENV CREDREM_SOURCE=/kit/src NUGET_PACKAGES=/kit/packages NuGetAudit=false \
    DOTNET_CLI_HOME=/tmp/dotnet HOME=/tmp DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
# credrem serve binds its own HTTPS port; switch off the image's default HTTP listener.
ENV ASPNETCORE_HTTP_PORTS=
# Non-root user that ships with the .NET images (compose overrides it with the owner of the folders).
USER 1654
ENTRYPOINT ["dotnet", "/app/credrem.dll"]
CMD ["--help"]

FROM build AS desktop-build
RUN AVALONIA_TELEMETRY_OPTOUT=1 dotnet publish src/CredRemediation.Desktop/CredRemediation.Desktop.csproj -c Release --use-current-runtime --self-contained \
      -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:DebugType=none -o /out/desktop && ls -l /out/desktop

FROM scratch AS desktop
COPY --from=desktop-build /out/desktop/credrem-desktop /

FROM mcr.microsoft.com/dotnet/runtime:10.0 AS gatherer
LABEL org.opencontainers.image.title="credgather" \
      org.opencontainers.image.description="Collects credentials from config files into an encrypted bundle"
WORKDIR /app
COPY --from=build /out/credgather/ ./
# Runs as root so it can read config files owned by any user on the mounted (read-only) host paths.
# Compose drops every capability except DAC_READ_SEARCH and makes the root filesystem read-only.
ENTRYPOINT ["dotnet", "/app/credgather.dll"]
CMD ["--help"]
