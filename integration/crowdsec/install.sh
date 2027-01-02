#!/usr/bin/env bash
set -euo pipefail
umask 022

# Pin CROWDSEC_REF to a reviewed commit when installing from a fork or a PR.
repository=${CROWDSEC_REPOSITORY:-RansomLook/OffensiveAgency}
ref=${CROWDSEC_REF:-main}
no_start=false
destdir=''
while (($#)); do
    case $1 in
        --no-start) no_start=true; shift ;;
        --destdir) destdir=${2:?Missing destination}; no_start=true; shift 2 ;;
        *) echo "Usage: bash install.sh [--no-start] [--destdir /absolute/path]" >&2; exit 1 ;;
    esac
done
if [[ -n "$destdir" && "$destdir" != /* ]]; then
    echo "--destdir must be absolute." >&2
    exit 1
fi
if [[ -z "$destdir" && $(id -u) != 0 ]]; then
    echo "Run as root, for example: curl -fsSL <install-url> | sudo bash" >&2
    exit 1
fi
if [[ $(uname -s) != Linux || ( -z "$destdir" && ! -d /run/systemd/system ) ]]; then
    echo "This installer requires Linux with systemd running." >&2
    exit 1
fi
for tool in curl install mktemp; do
    command -v "$tool" >/dev/null || { echo "Missing prerequisite: $tool" >&2; exit 1; }
done
python_bin=${PYTHON:-python3.13}
if [[ -z "${PYTHON:-}" ]] && ! command -v "$python_bin" >/dev/null; then
    python_bin=python3
fi
if ! "$python_bin" -c 'import sys; sys.exit(sys.version_info < (3, 13))'; then
    echo "Install Python 3.13+ with venv and pip, or set PYTHON=/path/to/python3.13." >&2
    exit 1
fi
cscli=/usr/bin/cscli
crowdsec_config=${CROWDSEC_CONFIG:-/etc/crowdsec/config.yaml}
if [[ -z "$destdir" ]]; then
    command -v systemctl >/dev/null
    cscli=$(command -v cscli) || { echo "Install CrowdSec before this connector." >&2; exit 1; }
    [[ -r "$crowdsec_config" ]] || { echo "Cannot read $crowdsec_config" >&2; exit 1; }
    import_help=$("$cscli" --config "$crowdsec_config" decisions import --help)
    for option in --format --batch --duration --reason; do
        if [[ "$import_help" != *"$option"* ]]; then
            echo "Installed cscli does not support decisions import $option; upgrade CrowdSec." >&2
            exit 1
        fi
    done
fi

tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
download() {
    curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL --retry 3 \
        --connect-timeout 15 --max-time 180 "$1" -o "$2"
}
base="https://raw.githubusercontent.com/$repository/$ref/integration/crowdsec"
for file in crowdsec_offensive_agency.py requirements.txt config.yaml \
    crowdsec-offensive-agency.service crowdsec-offensive-agency.timer; do
    download "$base/$file" "$tmp/$file"
done

config_dir="$destdir/etc/crowdsec-offensive-agency"
bin_dir="$destdir/usr/local/bin"
unit_dir="$destdir/etc/systemd/system"
app_dir="$destdir/opt/crowdsec-offensive-agency"
install -d -m 0755 "$bin_dir" "$unit_dir" "$app_dir"
"$python_bin" -m venv "$app_dir/venv"
"$app_dir/venv/bin/python" -m pip install --disable-pip-version-check --no-cache-dir \
    --only-binary=:all: -r "$tmp/requirements.txt"
"$app_dir/venv/bin/python" -I -B "$tmp/crowdsec_offensive_agency.py" --help >/dev/null
install -d -m 0700 "$config_dir" "$destdir/var/lib/crowdsec-offensive-agency"
if [[ ! -e "$config_dir/config.yaml" ]]; then
    # Quote paths as YAML strings, including paths containing apostrophes.
    quoted_cscli=${cscli//\'/\'\'}
    quoted_config=${crowdsec_config//\'/\'\'}
    while IFS= read -r line; do
        case "$line" in
            cscli:*) printf "cscli: '%s'\n" "$quoted_cscli" ;;
            crowdsec_config:*) printf "crowdsec_config: '%s'\n" "$quoted_config" ;;
            *) printf '%s\n' "$line" ;;
        esac
    done < "$tmp/config.yaml" > "$config_dir/config.yaml"
    chmod 0600 "$config_dir/config.yaml"
fi
install -m 0644 "$tmp/crowdsec_offensive_agency.py" "$app_dir/crowdsec_offensive_agency.py.new"
mv "$app_dir/crowdsec_offensive_agency.py.new" "$app_dir/crowdsec_offensive_agency.py"
printf '#!/usr/bin/env bash\nexec %q -I -B %q "$@"\n' \
    "$app_dir/venv/bin/python" "$app_dir/crowdsec_offensive_agency.py" > "$tmp/launcher"
install -m 0755 "$tmp/launcher" "$bin_dir/crowdsec-offensive-agency.new"
mv "$bin_dir/crowdsec-offensive-agency.new" "$bin_dir/crowdsec-offensive-agency"
install -m 0644 "$tmp/"*.service "$tmp/"*.timer "$unit_dir/"
if [[ -z "$destdir" ]]; then
    systemctl daemon-reload
fi
if [[ $no_start == false ]]; then
    /usr/local/bin/crowdsec-offensive-agency --config "$config_dir/config.yaml" --dry-run
    systemctl enable --now crowdsec-offensive-agency.timer
fi
echo "Installed. Configuration: $config_dir/config.yaml"
echo "Validate: crowdsec-offensive-agency --dry-run"
echo "Logs: journalctl -u crowdsec-offensive-agency.service"
