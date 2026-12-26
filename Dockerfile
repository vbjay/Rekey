# syntax=docker/dockerfile:1.7
# Builds both programs from source. Targets:
#   intake   - credrem (the main tool; runs 'serve' in docker compose, also 'setup' and every other command)
#   gatherer - credgather (Linux container; on Windows/IIS servers use the single-file .exe instead, see README)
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

FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS intake
LABEL org.opencontainers.image.title="credrem intake" \
      org.opencontainers.image.description="Decrypts credgather bundles and tracks credential rotation"
WORKDIR /app
COPY --from=build /out/credrem/ ./
# credrem serve binds its own HTTPS port; switch off the image's default HTTP listener.
ENV ASPNETCORE_HTTP_PORTS=
# Non-root user that ships with the .NET images.
USER $APP_UID
ENTRYPOINT ["dotnet", "/app/credrem.dll"]
CMD ["--help"]

FROM mcr.microsoft.com/dotnet/runtime:10.0 AS gatherer
LABEL org.opencontainers.image.title="credgather" \
      org.opencontainers.image.description="Collects credentials from config files into an encrypted bundle"
WORKDIR /app
COPY --from=build /out/credgather/ ./
# Runs as root so it can read config files owned by any user on the mounted (read-only) host paths.
# Compose drops every capability except DAC_READ_SEARCH and makes the root filesystem read-only.
ENTRYPOINT ["dotnet", "/app/credgather.dll"]
CMD ["--help"]
