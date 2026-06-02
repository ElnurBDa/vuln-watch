output "public_ip" {
  description = "Public IP of the VM. Create an A record pointing var.domain at this IP."
  value       = azurerm_public_ip.main.ip_address
}

output "ssh_command" {
  description = "Ready-to-paste SSH command for troubleshooting."
  value       = "ssh -i ${var.ssh_private_key_path} ${var.admin_username}@${azurerm_public_ip.main.ip_address}"
}

output "domain" {
  description = "FQDN VulnWatch is configured to serve on (after DNS is set)."
  value       = var.domain
}

output "resource_group_name" {
  description = "Resource group everything was deployed into (left intact on destroy)."
  value       = data.azurerm_resource_group.main.name
}

output "next_steps" {
  description = "What to do once apply finishes."
  value       = <<-EOT

    ────────────────────────────────────────────────────────────
    VulnWatch is up.

    1. Create a DNS A record:
         ${var.domain}   →   ${azurerm_public_ip.main.ip_address}

    2. Once DNS propagates, open:
         https://${var.domain}
       (Caddy will auto-issue a Let's Encrypt cert on first hit.)

    3. Before DNS, you can sanity-check over HTTP at the raw IP:
         http://${azurerm_public_ip.main.ip_address}

    4. SSH for troubleshooting:
         ssh -i ${var.ssh_private_key_path} ${var.admin_username}@${azurerm_public_ip.main.ip_address}

    5. Seeded admin credentials are in /opt/vulnwatch/FIRST_RUN.txt on the VM.
    ────────────────────────────────────────────────────────────

  EOT
}
