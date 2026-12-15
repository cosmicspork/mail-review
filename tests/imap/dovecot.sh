#!/usr/bin/env bash
# Start (or stop) a throwaway Dovecot for the IMAP integration tests.
#
#   tests/imap/dovecot.sh start [dir]   # prints the variables the tests read
#   tests/imap/dovecot.sh stop
#
# It makes a fresh test CA and a server certificate for 127.0.0.1 in dir
# (default target/imap-test), runs the dovecot/dovecot image with them, and
# waits until IMAP answers. Dovecot's static passdb takes any user name with the one
# password set here, and each test logs in as a user of its own, so every test
# starts from an empty mailbox. Uses podman when present, else docker; set
# CONTAINER to choose.
set -euo pipefail

# Pinned by digest (the multi-arch index of the 2.4.2 tag).
IMAGE=${DOVECOT_IMAGE:-docker.io/dovecot/dovecot:2.4.2@sha256:3fe299453447826694a42f7bb04b8ea12bc36bbc353fac154df05a0e7d6eaf48}
NAME=${DOVECOT_NAME:-mail-review-dovecot}
IMAPS_PORT=${DOVECOT_IMAPS_PORT:-31993}
IMAP_PORT=${DOVECOT_IMAP_PORT:-31143}
PASSWORD=${DOVECOT_PASSWORD:-mail-review-test}
if [ -z "${CONTAINER:-}" ]; then
  if command -v podman >/dev/null; then CONTAINER=podman; else CONTAINER=docker; fi
fi

case "${1:-}" in
  start)
    dir=$(mkdir -p "${2:-target/imap-test}" && cd "${2:-target/imap-test}" && pwd)
    openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=mail-review test CA" \
      -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign \
      -keyout "$dir/ca.key" -out "$dir/ca.pem" 2>/dev/null
    openssl req -newkey rsa:2048 -nodes -subj "/CN=localhost" \
      -keyout "$dir/tls.key" -out "$dir/tls.csr" 2>/dev/null
    printf 'subjectAltName=IP:127.0.0.1,DNS:localhost\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n' \
      > "$dir/ext.cnf"
    openssl x509 -req -in "$dir/tls.csr" -CA "$dir/ca.pem" -CAkey "$dir/ca.key" \
      -CAcreateserial -days 30 -extfile "$dir/ext.cnf" -out "$dir/tls.crt" 2>/dev/null
    # Read by the container's own user, which is not this one.
    chmod 0644 "$dir/tls.key" "$dir/tls.crt"
    "$CONTAINER" rm -f "$NAME" >/dev/null 2>&1 || true
    # Pull first, its progress on stderr: stdout is only the variables.
    "$CONTAINER" pull "$IMAGE" >&2
    "$CONTAINER" run -d --name "$NAME" \
      -e USER_PASSWORD="$PASSWORD" \
      -p "127.0.0.1:$IMAPS_PORT:31993" -p "127.0.0.1:$IMAP_PORT:31143" \
      -v "$dir/tls.crt:/etc/dovecot/ssl/tls.crt:ro,z" \
      -v "$dir/tls.key:/etc/dovecot/ssl/tls.key:ro,z" \
      "$IMAGE" >/dev/null
    for _ in $(seq 1 60); do
      if printf 'a LOGOUT\r\n' | timeout 2 openssl s_client -quiet -connect "127.0.0.1:$IMAPS_PORT" \
          -CAfile "$dir/ca.pem" 2>/dev/null | grep -q '^\* OK'; then
        echo "MAIL_REVIEW_IMAP_TEST=127.0.0.1:$IMAPS_PORT"
        echo "MAIL_REVIEW_IMAP_TEST_STARTTLS=127.0.0.1:$IMAP_PORT"
        echo "MAIL_REVIEW_IMAP_TEST_CA=$dir/ca.pem"
        echo "MAIL_REVIEW_IMAP_TEST_PASSWORD=$PASSWORD"
        exit 0
      fi
      sleep 1
    done
    "$CONTAINER" logs "$NAME" >&2 || true
    echo "dovecot did not answer on 127.0.0.1:$IMAPS_PORT" >&2
    exit 1
    ;;
  stop)
    "$CONTAINER" rm -f "$NAME" >/dev/null
    ;;
  *)
    echo "usage: $0 start [dir] | stop" >&2
    exit 2
    ;;
esac
