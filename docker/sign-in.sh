#!/bin/sh
# In the containers 'azure' and 'aws': signs you in there, so that Rekey can look up names, versions and dates in your vaults. Nobody else gets the login: it stays in this
# container's memory until 'sign-out' or until the container goes. You approve it in your own browser, on any computer. The API and the viewers never see it.
#   docker compose exec azure sign-in [--tenant example.com]      docker compose exec azure sign-out      docker compose exec azure signed-in
# Use an account that may only list: 'Key Vault Reader' in Azure; ListSecrets, ListSecretVersionIds and DescribeParameters in AWS.
set -eu
umask 077
mkdir -p "$HOME"
case "$(basename "$0") $REKEY_CLOUD" in
  "sign-in azure") az login --use-device-code --allow-no-subscriptions --output none "$@" && echo "Signed in to Azure." ;;
  "sign-out azure") az account clear >/dev/null 2>&1 || true; rm -rf "${AZURE_CONFIG_DIR:?}"; echo "Signed out." ;;
  "signed-in azure") az account show --query '{account:user.name,tenant:tenantId}' --output table ;;
  "sign-in aws")
    if [ -f "$HOME/.aws/config" ]; then aws sso login --use-device-code --no-browser "$@"
    else
      echo "AWS asks for your organization's start URL and its region. Take the defaults for the rest."
      # What an attempt that was cut off leaves would be in the way of the next.
      aws configure sso --use-device-code --no-browser --profile default "$@" || { rm -rf "$HOME/.aws"; exit 1; }
    fi
    echo "Signed in to AWS." ;;
  "sign-out aws") aws sso logout 2>/dev/null || true; rm -rf "$HOME/.aws"; echo "Signed out." ;;
  "signed-in aws") aws sts get-caller-identity --output table --region "${1:-$(sed -n 's/^sso_region *= *//p' "$HOME/.aws/config" 2>/dev/null | head -n 1 | grep . || echo us-east-1)}" ;;
esac
