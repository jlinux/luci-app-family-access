#!/bin/sh
set -eu

source_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
output=${1:?Usage: native/build.sh OUTPUT_DIRECTORY}
version=0.1.19-r11
mkdir -p "$output"
output=$(CDPATH='' cd -- "$output" && pwd)
work=$(mktemp -d)
trap 'find "$work" -depth -delete' 0

package() {
    name=$1
    arch=$2
    depends=$3
    description=$4
    source=$5
    staged="$work/$name"
    mkdir -p "$staged/root" "$staged/control"
    cp -a "$source/root/." "$staged/root/"
    for script in postinst prerm postrm; do
        if [ -f "$source/$script" ]; then
            install -m 0755 "$source/$script" "$staged/control/$script"
        fi
    done
    if [ "$name" = family-accessd ]; then
        install -m 0755 -D "$work/family-accessd.bin" "$staged/root/usr/sbin/family-accessd"
    else
        mkdir -p "$staged/root/www"
        cp -a "$source/htdocs/." "$staged/root/www/"
        resources="$staged/root/www/luci-static/resources"
        style_digest=$(sha256sum "$resources/family-access/overview.css")
        style_digest=${style_digest%% *}
        sed -i "s|^const stylesheetVersion = ''|const stylesheetVersion = '?v=$style_digest'|" \
            "$resources/view/family-access/overview.js"
    fi
    tar --format=gnu --sort=name --owner=0 --group=0 --mtime=@0 -C "$staged/root" -cf "$staged/data.tar" .
    installed_size=$(wc -c < "$staged/data.tar")
    gzip -n "$staged/data.tar"
    cat > "$staged/control/control" <<CONTROL
Package: $name
Version: $version
Architecture: $arch
Maintainer: family-access
Depends: $depends
Description: $description
Installed-Size: $installed_size
Section: net
Priority: optional
CONTROL
    tar --format=gnu --sort=name --owner=0 --group=0 --mtime=@0 -C "$staged/control" -cf "$staged/control.tar" .
    gzip -n "$staged/control.tar"
    printf '2.0\n' > "$staged/debian-binary"
    tar --format=gnu --sort=name --owner=0 --group=0 --mtime=@0 -C "$staged" -cf "$staged/package.tar" ./debian-binary ./data.tar.gz ./control.tar.gz
    gzip -n "$staged/package.tar"
    cp "$staged/package.tar.gz" "$output/${name}_${version}_${arch}.ipk"
}

(
    cd "$source_dir"
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1 go build -trimpath -buildvcs=false -ldflags='-s -w -buildid=' -o "$work/family-accessd.bin" ./cmd/family-accessd
)
package family-accessd x86_64 'rpcd, ubus, uci, ip-full, nftables-json, ca-bundle' 'Family device observation and time policies' "$source_dir/backend"
package luci-app-family-access all "luci-base, family-accessd (= $version)" 'LuCI family access management' "$source_dir/luci"
(
    cd "$output"
    sha256sum "family-accessd_${version}_x86_64.ipk" "luci-app-family-access_${version}_all.ipk" > SHA256SUMS
)
