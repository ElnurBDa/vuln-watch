# VulnWatch — Azure single-VM deployment

One-command deploy of the full VulnWatch stack (frontend + backend + worker +
mongo + redis) onto a single Debian 12 VM in Azure, fronted by Caddy with
automatic Let's Encrypt HTTPS.

## What gets created

The resource group is **referenced as a data source** (must already exist).
Everything else is created inside it.

| Resource | Purpose |
|---|---|
| `data.azurerm_resource_group.main` | existing RG you have Contributor on (e.g. `SRE-Test`) |
| `azurerm_virtual_network` + `azurerm_subnet` | private 10.0.0.0/16 / 10.0.1.0/24 |
| `azurerm_public_ip.main` | static public IP — point your A record here |
| `azurerm_network_security_group.main` | inbound 22 / 80 / 443 |
| `azurerm_linux_virtual_machine.main` | Debian 12, `Standard_B2s` by default |
| `null_resource.deploy` | rsyncs the repo and runs `docker compose up -d --build` |

Cloud-init handles **Docker + Caddy** install. The Terraform provisioner does
the **app deploy** so re-runs only re-upload + rebuild — no need to recreate
the VM when code changes.

## Prerequisites

- Terraform ≥ 1.6
- Azure CLI authenticated: `az login`
- An SSH key pair at `~/.ssh/id_rsa` / `~/.ssh/id_rsa.pub` (or set
  `ssh_public_key_path` / `ssh_private_key_path` to your preferred key)
- `rsync` and `bash` locally (used by the upload provisioner)

## Usage

```bash
# 1. Run from inside the repo's terraform/ dir
cd terraform
cp terraform.tfvars.example terraform.tfvars
$EDITOR terraform.tfvars      # set domain, location, etc.

# 2. Init & apply
terraform init
terraform apply

# 3. Read the next-steps output — it will print:
#    - the public IP (for your DNS A record)
#    - the SSH command
#    - where the seeded admin password is stored
```

### Passing the Gemini API key

Without a `GOOGLE_API_KEY` the CrewAI agents fail with `LLM credentials
not configured for the scanner provider`. Pass the key via env so it never
lands in `terraform.tfvars` or `terraform.tfstate`:

```bash
TF_VAR_gemini_api_key=AIza... terraform apply
```

Re-running with the same key is a no-op; rotating triggers `null_resource.deploy`
to re-run `deploy.sh`, which `sed`s the new value into `/opt/vulnwatch/.env`
and force-recreates `backend` + `worker` + `frontend`. State only stores a
SHA-256 of the key, never the value itself.

### DNS A record

After `apply`, **add a DNS A record** for the domain you set in
`terraform.tfvars`:

```
vulnwatch.elnubda.com   A   <public_ip>
```

Once DNS propagates (usually under 5 min), Caddy auto-issues a Let's Encrypt
cert on the first HTTPS hit. Open `https://vulnwatch.elnubda.com` and log in
with the seeded admin account stored in `/opt/vulnwatch/FIRST_RUN.txt` on the
VM.

## Re-deploying after code changes

`null_resource.deploy` is keyed on a hash of source files. Just run
`terraform apply` again — it will detect the change, rsync only the diff, and
re-run `docker compose up -d --build`.

To force a re-deploy without code changes:

```bash
terraform taint null_resource.deploy
terraform apply
```

## SSH for troubleshooting

```bash
$(terraform output -raw ssh_command)
# then on the VM:
cd /opt/vulnwatch
docker compose ps
docker compose logs -f backend
sudo journalctl -u caddy -f
cat FIRST_RUN.txt          # seeded admin password
```

## Tear-down

```bash
./destroy.sh
# or
terraform destroy
```

`destroy.sh` adds an explicit `type 'destroy' to confirm` prompt. It removes
**only the resources Terraform created inside the RG** (VM, NIC, NSG, VNet,
subnet, public IP). The RG itself is referenced as a data source and is left
alone.

After destroy, **remove the DNS A record** you created.

## Files

| File | Purpose |
|---|---|
| `providers.tf` | Terraform + AzureRM + null providers |
| `variables.tf` | Inputs (domain, region, VM size, SSH key paths …) |
| `main.tf` | RG, VNet, Subnet, PIP, NSG (22/80/443), NIC, VM |
| `cloud-init.yaml.tpl` | Boot-time: install Docker + Caddy, prep `/opt/vulnwatch` |
| `deploy.tf` | `null_resource` — wait → rsync repo → run `deploy.sh` |
| `deploy.sh` | Runs on the VM: gen secrets, write Caddyfile, `docker compose up` |
| `outputs.tf` | `public_ip`, `ssh_command`, `domain`, formatted `next_steps` |
| `terraform.tfvars.example` | Copy to `terraform.tfvars` and edit |
| `destroy.sh` | Confirm-then-`terraform destroy` wrapper |

## Security notes

- The VM's `/opt/vulnwatch/.env` holds Mongo / JWT / Fernet / admin secrets;
  it is `chmod 600` and owned by `azureuser`. Anyone with SSH gets it.
- Default `ssh_source_cidr = "*"` opens SSH to the world. Once the VM is
  reachable, lock it down to your /32 in `terraform.tfvars` and re-apply.
- Caddy uses Let's Encrypt's production endpoint. If you redeploy frequently
  on the same domain you may hit rate limits — point at the staging endpoint
  for testing.
- `prevent_destroy` is **not** set on the resource group; `terraform destroy`
  removes everything cleanly. If you want belt-and-braces protection, add
  `lifecycle { prevent_destroy = true }` to `azurerm_resource_group.main`.

## Sizing

`Standard_B2s` (2 vCPU / 4 GB) is the minimum that runs the full stack
including a `docker compose up --build`. If frontend (`bun run build`) or
backend (`pip install`) OOMs during build, bump to `Standard_B2ms` (2 vCPU /
8 GB) — same vCPU class, ~2× monthly cost. You can also pre-build images
locally and push to a registry to avoid building on the VM entirely.
