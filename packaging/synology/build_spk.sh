#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -lt 7 ] || [ "$#" -gt 8 ]; then
  echo "Usage: $0 <version> <arch: x86_64|aarch64> <daemon_bin> <cgi_bin> <mihomo_bin> <web_dist_dir> <output_spk> [geodata_dir]" >&2
  exit 2
fi

RAW_VERSION="$1"
ARCH="$2"
DAEMON_BIN="$3"
CGI_BIN="$4"
MIHOMO_BIN="$5"
WEB_DIST_DIR="$6"
OUT_SPK="$7"
GEODATA_DIR="${8:-}"

if [[ "${RAW_VERSION}" == *-* ]]; then
  SPK_VERSION="${RAW_VERSION}"
else
  SPK_VERSION="${RAW_VERSION}-4"
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK_DIR="$(mktemp -d)"
trap 'rm -rf "${WORK_DIR}"' EXIT

PKG_DIR="${WORK_DIR}/pkg"
SPK_DIR="${WORK_DIR}/spk"
mkdir -p \
  "${PKG_DIR}/bin" \
  "${PKG_DIR}/share/geodata" \
  "${PKG_DIR}/ui/images" \
  "${SPK_DIR}/conf" \
  "${SPK_DIR}/scripts"

# 1. Populate package.tgz contents (installed under /var/packages/clash-verge/target)
cp "${DAEMON_BIN}" "${PKG_DIR}/bin/verge-dsm-daemon"
cp "${MIHOMO_BIN}" "${PKG_DIR}/bin/verge-mihomo"
chmod 755 "${PKG_DIR}/bin/verge-dsm-daemon" "${PKG_DIR}/bin/verge-mihomo"

# Copy Vite DSM frontend bundle into ui/ (exposed by DSM at /webman/3rdparty/clash-verge/)
cp -R "${WEB_DIST_DIR}/." "${PKG_DIR}/ui/"
cp "${SCRIPT_DIR}/ui/config" "${PKG_DIR}/ui/config"
cp "${SCRIPT_DIR}/ui/dsm-wrapper.js" "${PKG_DIR}/ui/dsm-wrapper.js"
cp "${SCRIPT_DIR}/ui/dsm-boot-guard.js" "${PKG_DIR}/ui/dsm-boot-guard.js"
cp "${SCRIPT_DIR}/ui/images/"*.png "${PKG_DIR}/ui/images/"

# Normalize all static UI asset permissions to 0755 dirs / 0644 files, then 0755 for api.cgi
chmod -R u+rwX,go+rX,go-w "${PKG_DIR}/ui"
cp "${CGI_BIN}" "${PKG_DIR}/ui/api.cgi"
chmod 755 "${PKG_DIR}/ui/api.cgi"

cp "${SCRIPT_DIR}/conf/clash-verge.sc" "${PKG_DIR}/share/clash-verge.sc"

if [ -n "${GEODATA_DIR}" ] && [ -d "${GEODATA_DIR}" ]; then
  for f in Country.mmdb ASN.mmdb geosite.dat geoip.dat; do
    if [ -f "${GEODATA_DIR}/${f}" ]; then
      cp "${GEODATA_DIR}/${f}" "${PKG_DIR}/share/geodata/${f}"
    fi
  done
fi
chmod -R u+rwX,go+rX,go-w "${PKG_DIR}/share"

# Ensure LF line endings on DSM metadata/UI/port-config files
sed -i 's/\r$//' \
  "${PKG_DIR}/ui/config" \
  "${PKG_DIR}/ui/dsm-wrapper.js" \
  "${PKG_DIR}/ui/dsm-boot-guard.js" \
  "${PKG_DIR}/share/clash-verge.sc"

# Pack package.tgz with explicit top-level directory names (NO leading "./") and root:root ownership
( cd "${PKG_DIR}" && tar --owner=0 --group=0 -czf "${SPK_DIR}/package.tgz" bin share ui )
EXTRACT_SIZE="$(du -sk "${PKG_DIR}" | awk '{print $1}')"
CHECKSUM="$(md5sum "${SPK_DIR}/package.tgz" | awk '{print $1}')"
CREATE_TIME="$(date +%Y%m%d-%H:%M:%S)"

# 2. Populate top-level SPK conf, scripts, icons, and INFO
for cf in privilege resource; do
  cp "${SCRIPT_DIR}/conf/${cf}" "${SPK_DIR}/conf/${cf}"
  sed -i 's/\r$//' "${SPK_DIR}/conf/${cf}"
done

for sf in start-stop-status preinst postinst preuninst postuninst preupgrade postupgrade; do
  cp "${SCRIPT_DIR}/scripts/${sf}" "${SPK_DIR}/scripts/${sf}"
  sed -i 's/\r$//' "${SPK_DIR}/scripts/${sf}"
  chmod 755 "${SPK_DIR}/scripts/${sf}"
done

cp "${SCRIPT_DIR}/icons/PACKAGE_ICON.PNG" "${SPK_DIR}/PACKAGE_ICON.PNG"
cp "${SCRIPT_DIR}/icons/PACKAGE_ICON_256.PNG" "${SPK_DIR}/PACKAGE_ICON_256.PNG"

REPO_URL="https""://github.com/chriscainx/clash-verge-rev"

cat > "${SPK_DIR}/INFO" <<EOF
package="clash-verge"
version="${SPK_VERSION}"
os_min_ver="7.2-64570"
description="Clash Verge Rev for Synology DSM 7.2+ — Native DSM desktop window, zero extra login via DSM session authentication, full subscription/Merge/Script routing management, and stable :7897 HTTP/SOCKS5 mixed proxy."
description_chs="Clash Verge Rev 群晖 DSM 7.2+ 原生窗口套件 — 复用 DSM 管理员登录会话免二次鉴权，保留桌面端完整订阅、Merge/Script 预处理、代理链与规则分流能力，稳定提供 :7897 HTTP/SOCKS5 混合代理端口。"
displayname="Clash Verge"
arch="${ARCH}"
maintainer="chriscainx"
maintainer_url="${REPO_URL}"
distributor="chriscainx"
distributor_url="${REPO_URL}"
dsmuidir="ui"
dsmappname="SYNO.SDS.ClashVerge.Instance"
thirdparty="yes"
startable="yes"
ctl_stop="yes"
ctl_uninstall="yes"
silent_install="yes"
silent_upgrade="yes"
silent_uninstall="yes"
extractsize="${EXTRACT_SIZE}"
create_time="${CREATE_TIME}"
checksum="${CHECKSUM}"
EOF

# 3. Create final uncompressed GNU tar archive (.spk) with INFO strictly first,
#    no leading "./" prefixes, and root:root ownership.
OUT_DIR="$(dirname "${OUT_SPK}")"
mkdir -p "${OUT_DIR}"
OUT_ABS="$(cd "${OUT_DIR}" && pwd)/$(basename "${OUT_SPK}")"
rm -f "${OUT_ABS}"
( cd "${SPK_DIR}" && tar --format=gnu --owner=0 --group=0 -cf "${OUT_ABS}" INFO PACKAGE_ICON.PNG PACKAGE_ICON_256.PNG conf package.tgz scripts )

echo "Built Synology DSM 7.2+ SPK: ${OUT_ABS} (version=${SPK_VERSION}, arch=${ARCH}, extractsize=${EXTRACT_SIZE}KB, md5=${CHECKSUM})"
