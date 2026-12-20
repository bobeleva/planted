#!/bin/sh
# A certificate whose file name is not ASCII, scanned with and without a UTF-8 locale.
# Debian and Alpine's ca-certificates install one: NetLock_Arany_=Class_Gold=_Fo"tanu'si'tva'ny.crt, with the accents on the letters.
# A container that sets no LANG has the POSIX locale.
#
#   CBOMKIT=/path/to/cbomkit/bin/cbomkit sh repro/cbomkit-cli/certificate-file-name.sh
set -u
CBOMKIT="${CBOMKIT:-cbomkit}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir "$work/ascii" "$work/other-file" "$work/certificate"
openssl req -x509 -newkey rsa:2048 -nodes -keyout /dev/null -out "$work/server.crt" \
  -subj "/CN=app.example.test" -days 30 2>/dev/null
name="$(printf 'F\305\221tan\303\272s')"
cp "$work/server.crt" "$work/ascii/server.crt"
cp "$work/server.crt" "$work/other-file/server.crt"; echo text > "$work/other-file/$name.txt"
cp "$work/server.crt" "$work/certificate/server.crt"; cp "$work/server.crt" "$work/certificate/$name.crt"
for locale in C.UTF-8 C ""; do
  for target in ascii other-file certificate; do
    rm -f "$work/bom.json"
    env -u LANG -u LC_CTYPE -u LC_ALL ${locale:+LC_ALL=$locale} "$CBOMKIT" scan dir "$work/$target" -o "$work/bom.json" 2> "$work/err"
    status=$?
    printf 'LC_ALL=%-8s %-12s exit %s, report %s | %s\n' "${locale:-(unset)}" "$target" "$status" \
      "$([ -f "$work/bom.json" ] && echo written || echo missing)" "$(grep -v "Wrote CBOM" "$work/err" | head -1)"
  done
done
