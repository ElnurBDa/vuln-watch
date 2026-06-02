#!/usr/bin/env bash
# Tear down volumes and rebuild all services (fresh Mongo). Requires Docker Compose v2+.
set -euo pipefail
cd "$(dirname "$0")/.."
docker compose down -v
docker compose up --build -d
echo "Wait for one-shot seed: docker compose logs seed"
echo "Then open http://localhost:3000 (default admin from ADMIN_EMAIL / ADMIN_PASSWORD in .env)."
