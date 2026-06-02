#cloud-config
# Boot-time provisioning: install Docker + Caddy and prepare the box.
# The actual app deploy is driven from Terraform via SSH after this finishes
# (see deploy.tf → /usr/local/bin/vulnwatch-deploy).

package_update: true
package_upgrade: true

packages:
  - vim
  - btop
  - ca-certificates
  - curl
  - gnupg
  - lsb-release
  - git
  - python3
  - openssl
  - rsync
  - jq
  - debian-keyring
  - debian-archive-keyring
  - apt-transport-https

runcmd:
  - |
    set -eux

    # ── passwordless sudo for ${admin_username} (created by Azure provisioning)
    echo "${admin_username} ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/90-${admin_username}-nopasswd
    chmod 440 /etc/sudoers.d/90-${admin_username}-nopasswd

    # ── Docker (official repo)
    install -m 0755 -d /etc/apt/keyrings
    curl -fsSL https://download.docker.com/linux/debian/gpg | gpg --dearmor -o /etc/apt/keyrings/docker.gpg
    chmod a+r /etc/apt/keyrings/docker.gpg
    ARCH="$(dpkg --print-architecture)"
    CODENAME="$(. /etc/os-release && echo "$VERSION_CODENAME")"
    echo "deb [arch=$${ARCH} signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/debian $${CODENAME} stable" \
      > /etc/apt/sources.list.d/docker.list

    apt-get update -y
    apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
    systemctl enable --now docker
    groupadd -f docker
    usermod -aG docker ${admin_username}

    # ── Caddy (official Cloudsmith repo) — automatic HTTPS via Let's Encrypt
    curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' \
      | gpg --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
    curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' \
      | tee /etc/apt/sources.list.d/caddy-stable.list
    apt-get update -y
    apt-get install -y caddy
    systemctl enable --now caddy

    # ── Prepare /opt/vulnwatch as the app dir, owned by admin
    mkdir -p /opt/vulnwatch
    chown -R ${admin_username}:${admin_username} /opt/vulnwatch

final_message: "Cloud-init finished after $UPTIME seconds. Terraform's deploy step will now upload + start VulnWatch."
