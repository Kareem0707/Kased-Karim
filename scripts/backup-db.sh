#!/usr/bin/env bash
# =============================================================================
# KASED KARIM LUXURY LIGHTING - AUTOMATED DATABASE BACKUP ENGINE
# Schedule: Run every 4 hours via Cron: 0 */4 * * *
# Standards: ASVS Level 3 & Disaster Recovery RPO <= 4h, RTO <= 15m
# Features: Online atomic SQLite (.backup) AND/OR PostgreSQL (pg_dump),
#           gzip -9 compression, SHA256 checksum, 14-day retention rotation,
#           optional S3 / Cloudflare R2 remote sync.
# =============================================================================

set -eo pipefail

# 1. Configuration & Defaults
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"

# Load environment variables if .env exists
if [ -f "$PROJECT_ROOT/.env" ]; then
  # shellcheck disable=SC1091
  set -a && source "$PROJECT_ROOT/.env" && set +a
fi

DB_ENGINE="${DB_ENGINE:-sqlite}"
SQLITE_DB_PATH="${SQLITE_DB_PATH:-/data/kased_karim.db}"

DB_HOST="${DB_HOST:-postgres}"
DB_PORT="${DB_PORT:-5432}"
DB_NAME="${DB_NAME:-kased_karim_db}"
DB_USER="${DB_USER:-kased_admin}"

BACKUP_DIR="${BACKUP_DIR:-$PROJECT_ROOT/backups}"
RETENTION_DAYS="${BACKUP_RETENTION_DAYS:-14}"
TIMESTAMP="$(date +'%Y%m%d_%H%M%S')"
LOG_FILE="${BACKUP_DIR}/backup.log"

mkdir -p "$BACKUP_DIR"

log() {
  local msg="[$(date +'%Y-%m-%d %H:%M:%S')] $1"
  echo "$msg"
  echo "$msg" >> "$LOG_FILE"
}

calc_sha256() {
  local file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | cut -d' ' -f1
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file" | cut -d' ' -f1
  else
    echo "N/A"
  fi
}

upload_offsite() {
  local file_path="$1"
  local file_name="$2"
  if [ -n "${S3_BACKUP_BUCKET:-}" ] && command -v aws >/dev/null 2>&1; then
    log "☁️ جاري المزامنة مع التخزين السحابي البعيد (${S3_BACKUP_BUCKET})..."
    if aws s3 cp "$file_path" "s3://${S3_BACKUP_BUCKET}/backups/${file_name}"; then
      log "✅ تمت المزامنة السحابية بنجاح."
    else
      log "⚠️ تحذير: فشلت المزامنة السحابية إلى S3."
    fi
  fi
}

if ! command -v gzip >/dev/null 2>&1; then
  log "❌ خطأ: أداة gzip غير مثبتة في البيئة الحالية."
  exit 1
fi

log "================================================================="
log "▶ بدء تشغيل النسخ الاحتياطي التلقائي لقاعدة بيانات قاصد كريم (Engine: ${DB_ENGINE})"

# -----------------------------------------------------------------------------
# A. SQLite Online Atomic Backup (Active engine for server.js)
# -----------------------------------------------------------------------------
if [ "$DB_ENGINE" = "sqlite" ] || [ "$DB_ENGINE" = "both" ]; then
  if ! command -v sqlite3 >/dev/null 2>&1; then
    log "❌ خطأ: أداة sqlite3 غير مثبتة في البيئة الحالية."
    exit 1
  fi

  if [ ! -f "$SQLITE_DB_PATH" ]; then
    log "⚠️ ملف قاعدة بيانات SQLite غير موجود بعد في: ${SQLITE_DB_PATH} (قد يكون التطبيق قيد التهيئة الأولى)."
  else
    SQLITE_BACKUP_NAME="kased_karim_sqlite_${TIMESTAMP}.db.gz"
    SQLITE_BACKUP_PATH="${BACKUP_DIR}/${SQLITE_BACKUP_NAME}"
    TEMP_SQLITE_RAW="${BACKUP_DIR}/.tmp_sqlite_${TIMESTAMP}.db"
    TEMP_SQLITE_GZ="${SQLITE_BACKUP_PATH}.tmp"

    log "⏳ جاري أخذ نسخة متسقة (Online WAL-Safe .backup) من ${SQLITE_DB_PATH}..."
    if sqlite3 "$SQLITE_DB_PATH" ".timeout 5000" ".backup '${TEMP_SQLITE_RAW}'" && gzip -9 -c "$TEMP_SQLITE_RAW" > "$TEMP_SQLITE_GZ"; then
      rm -f "$TEMP_SQLITE_RAW"
      mv "$TEMP_SQLITE_GZ" "$SQLITE_BACKUP_PATH"
      BACKUP_SIZE="$(du -h "$SQLITE_BACKUP_PATH" | cut -f1)"
      CHECKSUM="$(calc_sha256 "$SQLITE_BACKUP_PATH")"
      log "✅ اكتمل النسخ الاحتياطي لـ SQLite بنجاح!"
      log "📁 اسم الملف: ${SQLITE_BACKUP_NAME} | 📦 الحجم: ${BACKUP_SIZE} | 🔒 SHA256: ${CHECKSUM}"
      upload_offsite "$SQLITE_BACKUP_PATH" "$SQLITE_BACKUP_NAME"
    else
      rm -f "$TEMP_SQLITE_RAW" "$TEMP_SQLITE_GZ"
      log "❌ فشل النسخ الاحتياطي لقاعدة بيانات SQLite!"
      exit 2
    fi
  fi
fi

# -----------------------------------------------------------------------------
# B. PostgreSQL Atomic Dump (When DB_ENGINE=postgres or both)
# -----------------------------------------------------------------------------
if [ "$DB_ENGINE" = "postgres" ] || [ "$DB_ENGINE" = "both" ]; then
  DB_PASSWORD="${DB_PASSWORD:?خطأ: متغير البيئة DB_PASSWORD مطلوب لتنفيذ النسخ الاحتياطي لـ PostgreSQL بمبدأ Fail-Closed.}"

  if ! command -v pg_dump >/dev/null 2>&1; then
    log "❌ خطأ: أداة pg_dump غير مثبتة في البيئة الحالية."
    exit 1
  fi

  PG_BACKUP_NAME="kased_karim_backup_${TIMESTAMP}.sql.gz"
  PG_BACKUP_PATH="${BACKUP_DIR}/${PG_BACKUP_NAME}"
  TEMP_PG="${PG_BACKUP_PATH}.tmp"

  log "⏳ جاري استخراج وضغط نسخة PostgreSQL (${DB_NAME}@${DB_HOST}:${DB_PORT})..."
  export PGPASSWORD="$DB_PASSWORD"
  if pg_dump -h "$DB_HOST" -p "$DB_PORT" -U "$DB_USER" "$DB_NAME" | gzip -9 > "$TEMP_PG"; then
    mv "$TEMP_PG" "$PG_BACKUP_PATH"
    BACKUP_SIZE="$(du -h "$PG_BACKUP_PATH" | cut -f1)"
    CHECKSUM="$(calc_sha256 "$PG_BACKUP_PATH")"
    log "✅ اكتمل النسخ الاحتياطي لـ PostgreSQL بنجاح!"
    log "📁 اسم الملف: ${PG_BACKUP_NAME} | 📦 الحجم: ${BACKUP_SIZE} | 🔒 SHA256: ${CHECKSUM}"
    upload_offsite "$PG_BACKUP_PATH" "$PG_BACKUP_NAME"
  else
    rm -f "$TEMP_PG"
    log "❌ فشل النسخ الاحتياطي لقاعدة بيانات PostgreSQL!"
    exit 2
  fi
fi

# -----------------------------------------------------------------------------
# C. Automatic Pruning / Rotation (Retention Policy: 14 days default)
# -----------------------------------------------------------------------------
log "🧹 جاري فحص النسخ القديمة وتطبيق سياسة الاستبقاء (${RETENTION_DAYS} يوماً)..."
DELETED_COUNT=0
while IFS= read -r old_file; do
  if [ -n "$old_file" ]; then
    rm -f "$old_file"
    log "  - تم حذف النسخة المؤرشفة القديمة: $(basename "$old_file")"
    DELETED_COUNT=$((DELETED_COUNT + 1))
  fi
done < <(find "$BACKUP_DIR" \( -name "kased_karim_backup_*.sql.gz" -o -name "kased_karim_sqlite_*.db.gz" \) -type f -mtime "+${RETENTION_DAYS}")

log "✨ تم تنظيف ${DELETED_COUNT} ملف نسخة قديمة."
log "🏁 اكتملت دورة النسخ الاحتياطي بنجاح. الموعد القادم بعد 4 ساعات."
log "================================================================="
