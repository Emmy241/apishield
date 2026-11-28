#!/usr/bin/env bash
# One-command local demo from a clean clone.
#   ./scripts/demo.sh            # http://127.0.0.1:8080
#   DEMO_PORT=8090 ./scripts/demo.sh
# Creates .env with random secrets if it does not exist (never overwrites one), builds and
# starts the stack, waits for readiness, and seeds synthetic demo data. Demo passwords are
# printed once by the seed step.
set -euo pipefail
cd "$(dirname "$0")/.."

command -v docker >/dev/null || { echo "docker is required" >&2; exit 1; }
docker compose version >/dev/null || { echo "docker compose v2 is required" >&2; exit 1; }

rand() { LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c "$1"; }

if [ ! -f .env ]; then
  cp .env.example .env
  sed -i.bak \
    -e "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=$(rand 32)|" \
    -e "s|^APISHIELD_SECRET_KEY=.*|APISHIELD_SECRET_KEY=$(rand 64)|" \
    -e "s|^TARGET_LAB_PASSWORD=.*|TARGET_LAB_PASSWORD=$(rand 32)|" \
    -e "s|^APISHIELD_APP_DB_PASSWORD=.*|APISHIELD_APP_DB_PASSWORD=$(rand 32)|" .env
  rm -f .env.bak
  echo "Created .env with random secrets (git-ignored)."
fi
if [ -n "${DEMO_PORT:-}" ]; then
  sed -i.bak -e "s|^WEB_PORT=.*|WEB_PORT=${DEMO_PORT}|" .env && rm -f .env.bak
  origins="http://127.0.0.1:${DEMO_PORT},http://localhost:${DEMO_PORT}"
  if grep -q '^APISHIELD_ALLOWED_ORIGINS=' .env; then
    sed -i.bak -e "s|^APISHIELD_ALLOWED_ORIGINS=.*|APISHIELD_ALLOWED_ORIGINS=${origins}|" .env && rm -f .env.bak
  else
    echo "APISHIELD_ALLOWED_ORIGINS=${origins}" >> .env
  fi
fi
port=$(grep '^WEB_PORT=' .env | cut -d= -f2)
port=${port:-8080}

echo "Building and starting the stack..."
docker compose up -d --build

echo -n "Waiting for readiness"
for _ in $(seq 1 90); do
  if curl -fsS "http://127.0.0.1:${port}/api/readyz" >/dev/null 2>&1; then echo " ready."; break; fi
  echo -n "."; sleep 2
done
curl -fsS "http://127.0.0.1:${port}/api/readyz" >/dev/null || {
  echo; echo "Stack did not become ready; see: docker compose logs" >&2; exit 1; }

echo "Seeding synthetic demo data..."
docker compose run --rm -T api python -m app.cli seed-demo 2>/dev/null | grep -v '^{"ts"'

cat <<MSG

APIShield is running at http://127.0.0.1:${port}
Sign in as owner@demo.apishield.local (passwords above; shown once on first seed).
Try: Projects -> "Demo: Target Lab assessment" -> New scan -> Extended -> type target-lab.
Stop with: docker compose down        (add -v to delete the demo database)
MSG
