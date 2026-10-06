#!/usr/bin/env bash
# Backs up Nyxel's own application database (user accounts, roles, invites,
# domain-verification records, notification integrations) -- NOT scan
# reports, which stay file-based on purpose (see DBAS_Engine/core/auth/db.py's
# own docstring) and are backed up by whatever already backs up the
# filesystem (DBAS_Engine/reports/).
#
# Usage:
#   ./scripts/backup_auth_db.sh [output_dir]
#
# Reads DBAS_DATABASE_URL the same way DBAS_Engine/core/auth/db.py does,
# falling back to the same documented local-dev default (see
# docker-compose.dev.yml) so this works out of the box against the local
# dev Postgres without any extra configuration.
#
# Restore with:
#   gunzip -c <dump_file> | psql "$DBAS_DATABASE_URL"

# DBAS_PG_CONTAINER: name of the Postgres Docker container to fall back to
# if the local pg_dump binary can't talk to the server (set empty to
# disable the fallback entirely). Defaults to docker-compose.dev.yml's
# own container_name, so local dev works out of the box.
DOCKER_PG_CONTAINER="${DBAS_PG_CONTAINER:-dbas-postgres-dev}"

set -uo pipefail  # NOT -e: the primary attempt is allowed to fail so the fallback below can run

DATABASE_URL="${DBAS_DATABASE_URL:-postgresql://dbas:dbas_dev_password@localhost:5433/dbas}"
OUTPUT_DIR="${1:-./backups}"
TIMESTAMP="$(date +%Y%m%d_%H%M%S)"
OUTPUT_FILE="${OUTPUT_DIR}/dbas_auth_db_${TIMESTAMP}.sql.gz"

mkdir -p "$OUTPUT_DIR"
chmod 700 "$OUTPUT_DIR"  # the dump contains hashed passwords + encrypted secrets -- owner-only

echo "[*] Backing up Nyxel auth database to ${OUTPUT_FILE}..."

if pg_dump "$DATABASE_URL" 2>/tmp/dbas_backup_err.$$ | gzip > "$OUTPUT_FILE"; then
    rm -f /tmp/dbas_backup_err.$$
else
    # Confirmed real friction, not a hypothetical: a locally-installed
    # pg_dump OLDER than the server majorv version (e.g. Homebrew's pg_dump
    # 14 against this project's postgres:16-alpine dev container) refuses
    # to dump at all -- Postgres's own, correct safety behavior, not a bug
    # in this script. Falls back to running pg_dump INSIDE the container,
    # which always matches its own server version exactly.
    echo "[!] Local pg_dump failed:" >&2
    cat /tmp/dbas_backup_err.$$ >&2
    rm -f /tmp/dbas_backup_err.$$
    if [ -n "$DOCKER_PG_CONTAINER" ] && docker ps --format '{{.Names}}' 2>/dev/null | grep -qx "$DOCKER_PG_CONTAINER"; then
        echo "[*] Falling back to pg_dump inside the '${DOCKER_PG_CONTAINER}' container (guaranteed matching version)..."
        DB_USER="$(echo "$DATABASE_URL" | sed -E 's#^[a-z]+://([^:]+):.*#\1#')"
        DB_NAME="$(echo "$DATABASE_URL" | sed -E 's#.*/([^/?]+)(\?.*)?$#\1#')"
        docker exec "$DOCKER_PG_CONTAINER" pg_dump -U "$DB_USER" "$DB_NAME" | gzip > "$OUTPUT_FILE"
    else
        echo "[x] No usable pg_dump (local failed, and container '${DOCKER_PG_CONTAINER}' isn't running). Aborting." >&2
        exit 1
    fi
fi

chmod 600 "$OUTPUT_FILE"

echo "[+] Backup complete: ${OUTPUT_FILE} ($(du -h "$OUTPUT_FILE" | cut -f1))"
echo "[*] Restore with: gunzip -c ${OUTPUT_FILE} | psql \"\$DBAS_DATABASE_URL\""
