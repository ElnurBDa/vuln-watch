#!/usr/bin/env bash
# Tear down the VulnWatch Azure deployment.
# Walks through `terraform destroy` with explicit confirmation.
set -euo pipefail

cd "$(dirname "$0")"

if [[ ! -f terraform.tfstate && ! -f .terraform/environment ]]; then
  echo "No Terraform state found in $(pwd). Nothing to destroy."
  exit 0
fi

echo "About to destroy:"
terraform state list 2>/dev/null || true
echo
echo "Note: the resource group (SRE-Test by default) is referenced via a"
echo "      data source — it will NOT be deleted, only the resources above."
echo
read -r -p "Type 'destroy' to confirm full teardown: " confirm
if [[ "$confirm" != "destroy" ]]; then
  echo "Aborted."
  exit 1
fi

terraform destroy -auto-approve

echo "Done. RG '$(terraform output -raw resource_group_name 2>/dev/null || echo SRE-Test)' is intact."
echo "Remember to remove the DNS A record for the domain you used."
