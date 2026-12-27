#!/usr/bin/env bash
set -euo pipefail

source_dir=$(cd -- "$(dirname -- "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
mkdir "$tmp/bin"
cat > "$tmp/bin/curl" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
url='' output=''
while (($#)); do
    case $1 in
        https://*) url=$1; shift ;;
        -o) output=$2; shift 2 ;;
        *) shift ;;
    esac
done
case "$url" in
    https://raw.githubusercontent.com/RansomLook/OffensiveAgency/main/integration/crowdsec/*) ;;
    *) echo "Unexpected integration source: $url" >&2; exit 1 ;;
esac
name=${url##*/}
[[ "$name" != "${FAIL_DOWNLOAD:-}" ]] || exit 22
cp -- "$SOURCE_DIR/$name" "$output"
SH
chmod +x "$tmp/bin/curl"
export SOURCE_DIR="$source_dir" PATH="$tmp/bin:$PATH"

if PYTHON=/bin/false bash "$source_dir/install.sh" --destdir "$tmp/unsupported"; then
    echo "Installer accepted an unsupported Python interpreter" >&2
    exit 1
fi
test ! -e "$tmp/unsupported/usr"
if FAIL_DOWNLOAD=crowdsec_offensive_agency.py bash "$source_dir/install.sh" --destdir "$tmp/failed"; then
    echo "Installer ignored a failed download" >&2
    exit 1
fi
test ! -e "$tmp/failed/usr"
bash "$source_dir/install.sh" --destdir "$tmp/staged"
test -x "$tmp/staged/usr/local/bin/crowdsec-offensive-agency"
"$tmp/staged/usr/local/bin/crowdsec-offensive-agency" --help >/dev/null
"$tmp/staged/opt/crowdsec-offensive-agency/venv/bin/python" -c 'import sys, yaml; assert sys.version_info >= (3, 13)'
test -f "$tmp/staged/etc/systemd/system/crowdsec-offensive-agency.timer"
config="$tmp/staged/etc/crowdsec-offensive-agency/config.yaml"
echo '# preserved during upgrade' >> "$config"
before=$(sha256sum "$config")
bash "$source_dir/install.sh" --destdir "$tmp/staged"
test "$before" = "$(sha256sum "$config")"
test "$(stat -c '%a' "$config")" = 600
test "$(stat -c '%a' "$tmp/staged/var/lib/crowdsec-offensive-agency")" = 700
sed "s|/usr/local/bin/crowdsec-offensive-agency|$tmp/staged/usr/local/bin/crowdsec-offensive-agency|" \
    "$source_dir/crowdsec-offensive-agency.service" > "$tmp/crowdsec-offensive-agency.service"
cp "$source_dir/crowdsec-offensive-agency.timer" "$tmp/"
systemd-analyze verify "$tmp/"*.service "$tmp/"*.timer
echo "Installer staging, upgrade preservation, failure handling and systemd units passed."
