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
for tool in curl sha256sum tar install mktemp; do
    command -v "$tool" >/dev/null || { echo "Missing prerequisite: $tool" >&2; exit 1; }
done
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
for file in go.mod go.sum main.go config.go feed.go config.yaml \
    crowdsec-offensive-agency.service crowdsec-offensive-agency.timer; do
    download "$base/$file" "$tmp/$file"
done

if command -v go >/dev/null; then
    go_bin=$(command -v go)
else
    # Temporary compiler; the installed connector has no Go runtime dependency.
    go_version=1.27.5
    case $(uname -m) in
        x86_64) arch=amd64; checksum=174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91 ;;
        aarch64|arm64) arch=arm64; checksum=6646f0fca41f88090aef3ebbfc2b93a80b33c329f16f8a140302809eea0ebbdb ;;
        *) echo "Install Go 1.23+ manually for this architecture." >&2; exit 1 ;;
    esac
    download "https://go.dev/dl/go$go_version.linux-$arch.tar.gz" "$tmp/go.tar.gz"
    echo "$checksum  $tmp/go.tar.gz" | sha256sum --check --status
    tar -xzf "$tmp/go.tar.gz" -C "$tmp"
    go_bin="$tmp/go/bin/go"
fi
(
    cd "$tmp"
    export GOCACHE="$tmp/build-cache" GOPATH="$tmp/gopath" GOTOOLCHAIN=local CGO_ENABLED=0
    export GOWORK=off GOFLAGS='' GOOS=linux GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org
    "$go_bin" build -mod=readonly -modcacherw -buildvcs=false -trimpath -o crowdsec-offensive-agency .
)

config_dir="$destdir/etc/crowdsec-offensive-agency"
bin_dir="$destdir/usr/local/bin"
unit_dir="$destdir/etc/systemd/system"
install -d -m 0755 "$bin_dir" "$unit_dir"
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
install -m 0755 "$tmp/crowdsec-offensive-agency" "$bin_dir/crowdsec-offensive-agency.new"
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
