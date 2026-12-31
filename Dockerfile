# syntax=docker/dockerfile:1.7
# Builds both programs from source. Targets:
#   intake   - rekey (the main tool; runs 'serve' in docker compose, also 'setup' and every other command), without the .NET SDK
#   builder  - rekey with the .NET SDK and the gatherer's source: compiles gatherers for the others in docker compose, and is all of rekey for 'docker run'
#   analyzers - the builder image with test packages, to build analyzers of your own (scripts/docker-up.sh --analyzers)
#   azure, aws - Microsoft's and Amazon's command line tools with rekey, to list what is in vaults (scripts/docker-up.sh --azure, --aws)
#   demo     - the intake image with python3, for 'rekey demo' (scripts/demo.sh)
#   gatherer - rekey-scan (Linux container; on Windows/IIS servers use the single-file .exe instead, see README)
#   desktop  - rekey-desktop for WSL and Linux desktops, shown in a window there (scripts/desktop-wsl.sh opens it)
#
# Behind a TLS-inspecting proxy, pass its CA so 'dotnet restore' can reach NuGet:
#   docker build --secret id=extra_ca,src=proxy-ca.crt ...

FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
# NuGet checks the signatures of packages by itself only in Windows; the first variable turns it on here.
ENV DOTNET_NUGET_SIGNATURE_VERIFICATION=true DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
RUN --mount=type=secret,id=extra_ca,required=false \
    if [ -f /run/secrets/extra_ca ]; then cp /run/secrets/extra_ca /usr/local/share/ca-certificates/extra-ca.crt && update-ca-certificates; fi
# Every package is compared with the list in docker/packages.txt before anything in it can run.
COPY docker/check-packages.sh docker/packages.txt /
ARG PACKAGES=check
WORKDIR /src
COPY Directory.Build.props Rekey.slnx docker-compose.yml ./
COPY src/ src/
RUN dotnet restore src/Rekey.Tool/Rekey.Tool.csproj \
 && dotnet restore src/Rekey.Gatherer/Rekey.Gatherer.csproj \
 && sh /check-packages.sh /root/.nuget/packages
RUN dotnet publish src/Rekey.Tool/Rekey.Tool.csproj -c Release -o /out/rekey --no-restore \
 && dotnet publish src/Rekey.Gatherer/Rekey.Gatherer.csproj -c Release -o /out/rekey-scan --no-restore

# Everything the builder needs to build gatherers without internet access: the gatherer's source, and every package a build uses.
# Publishing once per system, with the same options as GathererBuilder.cs, is what fetches the packages.
FROM build AS gatherer-kit
ARG PACKAGES=check
WORKDIR /kit/src
COPY Directory.Build.props Rekey.slnx ./
COPY src/Rekey.Core/ src/Rekey.Core/
COPY src/Analyzers/ src/Analyzers/
COPY src/Rekey.Gatherer/ src/Rekey.Gatherer/
RUN rm -rf src/Analyzers/3rdParty && cp -r /kit/src /tmp/warm && cd /tmp/warm && for rid in win-x64 linux-x64; do \
      export NUGET_PACKAGES=/kit/packages; \
      dotnet restore src/Rekey.Gatherer/Rekey.Gatherer.csproj -r $rid -p:Configuration=Release -p:SelfContained=true -p:PublishSingleFile=true \
        && sh /check-packages.sh /kit/packages \
        && dotnet publish src/Rekey.Gatherer/Rekey.Gatherer.csproj -c Release -r $rid --self-contained --no-restore \
          -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:DebugType=none -o /tmp/out/$rid || exit 1; \
    done && chmod -R a+rX /kit

# What the intake and the builder have in common.
FROM build AS files
COPY docker/first-run.sh docker/start.sh docker/firewall/vector.yaml /files/app/
COPY --chmod=755 docker/sign-in.sh /files/vaults/sign-in
RUN cd /files/vaults && ln -s sign-in sign-out && ln -s sign-in signed-in && mv /files/vaults /vaults
COPY --chmod=755 docker/rekey.sh /files/usr/local/bin/rekey
COPY --chmod=755 docker/get-viewer.sh /files/usr/local/bin/get-viewer
RUN cp -r /out/rekey/. /files/app/ && install -d -m 700 -o 1654 -g 1654 /files/deploy

FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS intake
LABEL org.opencontainers.image.title="rekey intake" \
      org.opencontainers.image.description="Decrypts rekey-scan bundles and tracks credential rotation"
WORKDIR /app
# With /deploy, where a new volume gets its owner from.
COPY --from=files /files/ /
# rekey serve binds its own HTTPS port; switch off the image's default HTTP listener.
ENV HOME=/tmp ASPNETCORE_HTTP_PORTS=
# Non-root user that ships with the .NET images (compose overrides it with the owner of the files).
USER 1654
# Without arguments: sets up /deploy the first time, then serves. With arguments: that rekey command.
ENTRYPOINT ["/bin/sh", "/app/start.sh"]
CMD []

# The only image with the .NET 10 SDK. In docker compose it runs 'rekey builder'. By itself (docker run -v rekey:/deploy ...) it does everything, like the intake
# image, and compiles gatherers too.
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS builder
LABEL org.opencontainers.image.title="rekey builder" \
      org.opencontainers.image.description="rekey with all it needs to build gatherers offline"
WORKDIR /app
COPY --from=gatherer-kit /kit/ /kit/
COPY --from=files /files/ /
# The container's own disk is read-only: builds work on a copy in /tmp.
ENV REKEY_SOURCE=/kit/src NUGET_PACKAGES=/kit/packages NuGetAudit=false \
    DOTNET_CLI_HOME=/tmp/dotnet HOME=/tmp DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 ASPNETCORE_HTTP_PORTS=
USER 1654
ENTRYPOINT ["/bin/sh", "/app/start.sh"]
CMD []

# Tests and builds analyzers of your own ('rekey analyzer-builder', started by scripts/docker-up.sh --analyzers). The builder's image with the packages the example's tests
# need, so it works without a network too.
FROM build AS analyzer-kit
ARG PACKAGES=check
COPY --from=files /files/app/ /app/
COPY src/Analyzers/3rdParty/ /analyzers/
RUN mkdir /kit && export REKEY_CORE=/app/Rekey.Core.dll NUGET_PACKAGES=/kit/analyzer-packages && cd /analyzers \
 && dotnet restore Acme.Analyzers.Tests/Acme.Analyzers.Tests.csproj && sh /check-packages.sh /kit/analyzer-packages && chmod -R a+rX /kit

FROM builder AS analyzers
LABEL org.opencontainers.image.title="rekey analyzers" \
      org.opencontainers.image.description="Builds analyzers of your own for rekey"
COPY --from=analyzer-kit /kit/analyzer-packages/ /kit/analyzer-packages/
# Other packages go to /tmp, for one build only: the container's own disk is read-only.
ENV REKEY_ANALYZERS=/analyzers REKEY_CORE=/app/Rekey.Core.dll NUGET_FALLBACK_PACKAGES="/kit/analyzer-packages;/kit/packages"
CMD ["analyzer-builder"]

# The only two that look into vaults: names, versions and dates, never values. They reach their cloud only through the firewall (docker/firewall).
FROM mcr.microsoft.com/azure-cli:latest AS azure
LABEL org.opencontainers.image.title="rekey Azure vaults" \
      org.opencontainers.image.description="Lists names, versions and dates in Azure Key Vault for rekey"
USER root
COPY --from=intake /usr/share/dotnet/ /usr/share/dotnet/
COPY --from=files /files/app/ /app/
COPY --from=files /vaults/ /usr/local/bin/
# Its settings and the sign-in are in memory only. It tells Microsoft nothing about how it is used.
ENV REKEY_CLOUD=azure HOME=/tmp/home AZURE_CONFIG_DIR=/tmp/home/azure AZURE_CORE_COLLECT_TELEMETRY=0 AZURE_CORE_NO_COLOR=1 AZURE_CORE_LOGIN_EXPERIENCE_V2=off \
    PATH=/usr/local/bin:/usr/bin:/bin:/usr/share/dotnet DOTNET_RUNNING_IN_CONTAINER=true DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1 DOTNET_CLI_TELEMETRY_OPTOUT=1 ASPNETCORE_HTTP_PORTS=
WORKDIR /tmp
USER 1654
ENTRYPOINT ["dotnet", "/app/rekey.dll"]
CMD ["vault-lookup", "azure"]

FROM amazon/aws-cli:latest AS aws
LABEL org.opencontainers.image.title="rekey AWS vaults" \
      org.opencontainers.image.description="Lists names, versions and dates in AWS Secrets Manager and Parameter Store for rekey"
USER root
RUN ls /usr/lib64/libstdc++.so.6 >/dev/null 2>&1 || { yum install -y libstdc++ && yum clean all; }
COPY --from=intake /usr/share/dotnet/ /usr/share/dotnet/
COPY --from=files /files/app/ /app/
COPY --from=files /vaults/ /usr/local/bin/
ENV REKEY_CLOUD=aws HOME=/tmp/home AWS_PAGER= AWS_CLI_AUTO_PROMPT=off AWS_EC2_METADATA_DISABLED=true \
    PATH=/usr/local/bin:/usr/bin:/bin:/usr/share/dotnet DOTNET_RUNNING_IN_CONTAINER=true DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1 DOTNET_CLI_TELEMETRY_OPTOUT=1 ASPNETCORE_HTTP_PORTS=
WORKDIR /tmp
USER 1654
ENTRYPOINT ["dotnet", "/app/rekey.dll"]
CMD ["vault-lookup", "aws"]

# 'rekey demo' and its servers. They run the remediation scripts it makes, and those need python3.
FROM intake AS demo
LABEL org.opencontainers.image.title="rekey demo"
USER root
RUN command -v python3 >/dev/null || { apt-get update && apt-get install -y --no-install-recommends python3 && rm -rf /var/lib/apt/lists/*; }
COPY docker/demo-host.sh ./
USER 1654
ENTRYPOINT ["dotnet", "/app/rekey.dll", "demo"]

FROM build AS desktop-build
ARG PACKAGES=check
RUN dotnet restore src/Rekey.Desktop/Rekey.Desktop.csproj --use-current-runtime -p:Configuration=Release -p:SelfContained=true && sh /check-packages.sh /root/.nuget/packages
RUN AVALONIA_TELEMETRY_OPTOUT=1 dotnet publish src/Rekey.Desktop/Rekey.Desktop.csproj -c Release --use-current-runtime --self-contained --no-restore \
      -p:PublishSingleFile=false -p:DebugType=none -o /out/desktop

# Only the viewer: it asks the API for everything.
FROM mcr.microsoft.com/dotnet/runtime-deps:10.0 AS desktop
LABEL org.opencontainers.image.title="rekey desktop viewer"
RUN apt-get update && apt-get install -y --no-install-recommends libx11-6 libice6 libsm6 libxext6 libxi6 libxrandr2 libxcursor1 libfontconfig1 fonts-dejavu-core && rm -rf /var/lib/apt/lists/*
COPY --from=desktop-build /out/desktop/ /desktop/
USER 1654
ENTRYPOINT ["/desktop/rekey-desktop"]
CMD []

# For scripts/packages.sh, which writes docker/packages.txt.
FROM build AS package-lists
COPY --from=build /packages.found /found/1
COPY --from=gatherer-kit /packages.found /found/2
COPY --from=analyzer-kit /packages.found /found/3
COPY --from=desktop-build /packages.found /found/4
RUN LC_ALL=C sort -u /found/* > /packages.sorted
FROM scratch AS package-list
COPY --from=package-lists /packages.sorted /packages.txt

FROM mcr.microsoft.com/dotnet/runtime:10.0 AS gatherer
LABEL org.opencontainers.image.title="rekey-scan" \
      org.opencontainers.image.description="Collects credentials from config files into an encrypted bundle"
WORKDIR /app
COPY --from=build /out/rekey-scan/ ./
# Runs as root so it can read config files owned by any user on the mounted (read-only) host paths.
# Compose drops every capability except DAC_READ_SEARCH and makes the root filesystem read-only.
ENTRYPOINT ["dotnet", "/app/rekey-scan.dll"]
CMD ["--help"]
