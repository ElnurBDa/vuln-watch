variable "location" {
  description = "Azure region. Ignored — location is inherited from the existing resource group. Kept for documentation only."
  type        = string
  default     = "westeurope"
}

variable "resource_group_name" {
  description = "Existing Azure resource group to deploy into. Must already exist; the deployer only needs Contributor at this scope."
  type        = string
  default     = "SRE-Test"
}

variable "vm_name" {
  description = "Name of the virtual machine."
  type        = string
  default     = "vulnwatch-vm"
}

variable "vm_size" {
  description = "Azure VM SKU. Default Standard_B2s = 2 vCPU / 4 GB RAM (minimal)."
  type        = string
  default     = "Standard_B2s"
}

variable "os_disk_size_gb" {
  description = "OS disk size in GB. Default 64 keeps headroom for Docker images + Trivy DB."
  type        = number
  default     = 64
}

variable "admin_username" {
  description = "OS-level admin user."
  type        = string
  default     = "azureuser"
}

variable "ssh_public_key_path" {
  description = "Path to SSH public key injected into the VM."
  type        = string
  default     = "~/.ssh/id_rsa.pub"
}

variable "ssh_private_key_path" {
  description = "Path to matching SSH private key — used by Terraform to upload the app."
  type        = string
  default     = "~/.ssh/id_rsa"
}

variable "domain" {
  description = "FQDN to serve VulnWatch on. After apply, point an A record to the output IP."
  type        = string
  default     = "vulnwatch.elnubda.com"
}

variable "repo_local_path" {
  description = "Local path to the VulnWatch repo (uploaded to the VM at apply time)."
  type        = string
  default     = "../"
}

variable "ssh_source_cidr" {
  description = "Source CIDR allowed to SSH. Set to your /32 to lock SSH down. '*' = open."
  type        = string
  default     = "*"
}

variable "gemini_api_key" {
  description = <<-EOT
    Google Gemini API key written into /opt/vulnwatch/.env as GOOGLE_API_KEY.
    Empty (default) leaves the existing value alone — the agents will return
    "LLM credentials not configured" until set.

    Pass via environment so the secret never lands in tfvars on disk:
        TF_VAR_gemini_api_key=AIza... terraform apply
  EOT
  type        = string
  default     = ""
  sensitive   = true
}
