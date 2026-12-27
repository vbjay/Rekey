#!/bin/sh
# 'credrem <command>' in a container: docker exec credrem credrem token list. The deployment is in /deploy, or in folders of / in compose's intake.
if [ -e /deploy/config/deployment.json ]; then cd /deploy; else cd /; fi
exec dotnet /app/credrem.dll "$@"
