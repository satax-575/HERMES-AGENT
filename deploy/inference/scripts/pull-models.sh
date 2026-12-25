#!/bin/sh
set -eu

ALLOWLIST_FILE="/scripts/allowed-models.txt"

if [ "$#" -eq 0 ]; then
  echo "Usage: pull-models.sh <model> [model...]" >&2
  exit 1
fi

if [ ! -r "$ALLOWLIST_FILE" ]; then
  echo "ERROR: Allowlist file not readable: $ALLOWLIST_FILE" >&2
  exit 1
fi

is_allowed_model() {
  target="$1"
  if [ -z "$target" ]; then
    return 1
  fi
  case "$target" in
    *[[:space:]]*) return 1 ;;
  esac

  while IFS= read -r line || [ -n "$line" ]; do
    clean="$(printf '%s' "$line" | tr -d '\r' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
    case "$clean" in
      ""|\#*) continue ;;
    esac
    if [ "$clean" = "$target" ]; then
      return 0
    fi
  done < "$ALLOWLIST_FILE"

  return 1
}

for model in "$@"; do
  if ! is_allowed_model "$model"; then
    echo "ERROR: Model '$model' is not in allowlist ($ALLOWLIST_FILE). Refusing download." >&2
    exit 1
  fi
done

ollama serve >/tmp/ollama-serve.log 2>&1 &
SERVER_PID=$!

cleanup() {
  kill "$SERVER_PID" 2>/dev/null || true
  wait "$SERVER_PID" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

ready=0
attempt=0
while [ "$attempt" -lt 30 ]; do
  if ollama list >/dev/null 2>&1; then
    ready=1
    break
  fi
  attempt=$((attempt + 1))
  sleep 1
done

if [ "$ready" -ne 1 ]; then
  echo "ERROR: Temporary Ollama server did not become ready." >&2
  cat /tmp/ollama-serve.log >&2 || true
  exit 1
fi

for model in "$@"; do
  echo "Pulling allowed model: $model"
  ollama pull "$model"
done

echo "Models currently in /models:"
ollama list
