# App deployment driven over SSH.
#
# 1. Wait for cloud-init to finish (Docker + Caddy installed).
# 2. rsync the local repo (excluding heavy / machine-specific dirs) to /opt/vulnwatch.
# 3. Run the on-VM deploy.sh, which generates secrets, writes Caddyfile, and
#    runs `docker compose up -d --build`.
#
# Re-runs whenever any tracked source file changes (see triggers.source_hash).

locals {
  rsync_excludes = [
    ".git",
    ".github",
    "node_modules",
    "**/__pycache__",
    "**/.pytest_cache",
    "**/.mypy_cache",
    "**/.venv",
    "**/dist",
    "**/build",
    "frontend/node_modules",
    "RESEARCH/build/node_modules",
    "RESEARCH/build/render",
    "terraform/.terraform",
    "terraform/terraform.tfstate*",
    "terraform/*.tfplan",
    "**/.terraform",
    ".env",
    ".vscode",
    ".idea",
    "*.pptx",
    "*.docx",
  ]
  rsync_exclude_args = join(" ", [for p in local.rsync_excludes : format("--exclude=%q", p)])
}

# Hash key files so the provisioner re-runs when code changes.
data "external" "source_hash" {
  program = ["bash", "-c", <<-EOT
    cd "${var.repo_local_path}" 2>/dev/null || cd "${path.module}/.."
    h=$(find . \
      -path './.git' -prune -o \
      -path './node_modules' -prune -o \
      -path './frontend/node_modules' -prune -o \
      -path './**/__pycache__' -prune -o \
      -path './terraform/.terraform' -prune -o \
      -path './RESEARCH/build/node_modules' -prune -o \
      -type f \( -name '*.py' -o -name '*.ts' -o -name '*.tsx' -o -name '*.json' -o -name '*.yml' -o -name '*.yaml' -o -name '*.conf' -o -name 'Dockerfile' \) \
      -print0 2>/dev/null | sort -z | xargs -0 sha256sum 2>/dev/null | sha256sum | cut -d' ' -f1)
    printf '{"hash":"%s"}\n' "$h"
  EOT
  ]
}

resource "null_resource" "deploy" {
  triggers = {
    vm_id       = azurerm_linux_virtual_machine.main.id
    domain      = var.domain
    source_hash = data.external.source_hash.result.hash
    # Hash, never the value, so a key rotation re-triggers deploy without
    # leaking the secret into terraform.tfstate.
    gemini_key_hash = var.gemini_api_key == "" ? "" : sha256(var.gemini_api_key)
  }

  connection {
    type        = "ssh"
    host        = azurerm_public_ip.main.ip_address
    user        = var.admin_username
    private_key = file(var.ssh_private_key_path)
    timeout     = "5m"
  }

  # Wait for cloud-init to finish (Docker + Caddy installed and ready).
  provisioner "remote-exec" {
    inline = [
      "set -e",
      "echo 'waiting for cloud-init...'",
      "sudo cloud-init status --wait",
      "command -v docker >/dev/null && docker --version",
      "command -v caddy  >/dev/null && caddy version",
      "sudo install -d -o ${var.admin_username} -g ${var.admin_username} /opt/vulnwatch",
    ]
  }

  # Upload the repo via rsync over the same SSH connection.
  provisioner "local-exec" {
    command = <<-EOT
      set -euo pipefail
      rsync -az --delete \
        ${local.rsync_exclude_args} \
        -e "ssh -i ${pathexpand(var.ssh_private_key_path)} -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/dev/null" \
        "${pathexpand(var.repo_local_path)}/" \
        "${var.admin_username}@${azurerm_public_ip.main.ip_address}:/opt/vulnwatch/"
    EOT
  }

  # Run the on-VM deploy script (writes .env + Caddyfile, then docker compose up).
  # GEMINI_API_KEY is passed as an env var (not on the command line) so it never
  # appears in `ps`. `sudo --preserve-env=GEMINI_API_KEY` carries it across the
  # privilege boundary; `sudo -E` would leak everything.
  provisioner "remote-exec" {
    inline = [
      "set -e",
      "chmod +x /opt/vulnwatch/terraform/deploy.sh",
      "export GEMINI_API_KEY='${var.gemini_api_key}'",
      "sudo --preserve-env=GEMINI_API_KEY DOMAIN='${var.domain}' ADMIN_USER='${var.admin_username}' /opt/vulnwatch/terraform/deploy.sh",
    ]
  }
}
