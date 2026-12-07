#!/usr/bin/env bash
# Rex for Windows on Linux: the official Windows app under Wine, backed by the
# native Linux Rex server.
#
#   curl -fsSL https://raw.githubusercontent.com/teddytennant/rex-linux/main/install.sh | bash
#
# Run it again to update. `bash install.sh --uninstall` removes it.
# `--update-app` only fetches a newer signed build of the app; a timer runs it.
set -euo pipefail

REPO_RAW=${REX_LINUX_RAW:-https://raw.githubusercontent.com/teddytennant/rex-linux/main}
APPCAST=https://dl.superlogical.com/public/rex-win32/preview/appcast.xml
REX_INSTALL=https://pkgs.superlogical.com/rex/install.sh
# sha256 of rexwine.exe at this commit; build.sh keeps it in step.
REXWINE_SHA256=2c34ab140ed4cd50c87c685836f29e2b3bdccd4e4f7ab6115eae43eff68d37da
DXVK_VERSION=3.2
DXVK_SHA256=17449ed21602377971289eb2984750699825ac1bac3bbfa2426b2bba0f355692
# The Ed25519 key Rex for Windows checks its own updates with (it is in rex.exe).
REX_UPDATE_KEY=u3vtPf8/oy5CrZq48RgYO0gUXP4hj8P3O27EIw7xRGc=

DATA=${XDG_DATA_HOME:-$HOME/.local/share}/rex-linux
PREFIX=$DATA/prefix
BIN=$HOME/.local/bin
APPS=${XDG_DATA_HOME:-$HOME/.local/share}/applications
ICONS=${XDG_DATA_HOME:-$HOME/.local/share}/icons/hicolor
WINEUSER=${USER:-$(id -un)}
APPDIR=$PREFIX/drive_c/users/$WINEUSER/AppData/Local/Superlogical/Rex
WINDIR=$PREFIX/drive_c/windows
UNITS=${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user

if [ -t 1 ]; then
	B=$'\e[1m' D=$'\e[2m' G=$'\e[32m' Y=$'\e[33m' R=$'\e[31m' C=$'\e[36m' N=$'\e[0m'
else
	B='' D='' G='' Y='' R='' C='' N=''
fi
step() { printf '%s==>%s %s%s%s\n' "$C" "$N" "$B" "$*" "$N"; }
ok() { printf '    %s✓%s %s\n' "$G" "$N" "$*"; }
note() { printf '    %s%s%s\n' "$D" "$*" "$N"; }
warn() { printf '    %s!%s %s\n' "$Y" "$N" "$*" >&2; }
die() {
	printf '%serror:%s %s\n' "$R" "$N" "$*" >&2
	exit 1
}
have() { command -v "$1" > /dev/null 2>&1; }

# Questions go to the terminal even when the script itself comes from a pipe.
ask() {
	local answer
	[ -r /dev/tty ] || return 1
	printf '    %s?%s %s [y/N] ' "$Y" "$N" "$1" > /dev/tty
	read -r answer < /dev/tty || return 1
	case $answer in [yY]*) return 0 ;; *) return 1 ;; esac
}

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

# Where helper files come from: next to this script in a checkout, else GitHub.
SRC=
if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]}" ]; then
	d=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
	[ -f "$d/rexwine.exe" ] && [ -f "$d/rex-ssh" ] && SRC=$d
fi
fetch_helper() { # name dest
	if [ -n "$SRC" ]; then
		cp "$SRC/$1" "$2"
	else
		curl -fsSL "$REPO_RAW/$1" -o "$2"
	fi
}

wine_env() {
	export WINEPREFIX=$PREFIX WINEDEBUG=-all
	export WINEDLLOVERRIDES="winemenubuilder.exe=d;mscoree=;mshtml="
	# Wine registers whatever fonts it can see; keep that to rex-fonts' set.
	if [ -f "$DATA/fonts.conf" ]; then export FONTCONFIG_FILE=$DATA/fonts.conf; fi
	unset REX_SERVER REX_SESSION REX_BLOCK REX_CLIENT REX_RUNTIME_DIR
}

rex_version() { rex version 2> /dev/null | head -1 | awk '{print $2}'; }
version_ge() { [ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -1)" = "$2" ]; }

# --- the app, from Superlogical's update feed ----------------------------

# Sets build, url, size, sig and need (the Rex release the build was made
# from, e.g. "Rex 1.0.2-preview.1 (`e4ea822...`)") from the newest item.
read_appcast() {
	local item enc
	curl -fsSL "$APPCAST" -o "$TMP/appcast.xml" || die "could not read $APPCAST"
	item=$(awk '/<item>/ {n++} n == 1' "$TMP/appcast.xml")
	need=$(grep -oE 'Rex [0-9]+\.[0-9]+\.[0-9]+[^ ]*' <<< "$item" | awk '{print $2; exit}' || true)
	build=$(sed -n 's/.*<sparkle:version>\([0-9]*\)<.*/\1/p' <<< "$item" | head -1)
	enc=$(grep '<enclosure' <<< "$item" | head -1 || true)
	url=$(sed -n 's/.*url="\([^"]*\)".*/\1/p' <<< "$enc")
	size=$(sed -n 's/.*length="\([0-9]*\)".*/\1/p' <<< "$enc")
	sig=$(sed -n 's/.*sparkle:edSignature="\([^"]*\)".*/\1/p' <<< "$enc")
	[ -n "$build" ] && [ -n "$url" ] && [ -n "$size" ] && [ -n "$sig" ] || die "could not find a signed download in the appcast"
}

app_current() { [ -f "$APPDIR/rex.exe" ] && [ "$(cat "$DATA/build" 2> /dev/null)" = "$build" ]; }

# The same check the app's own updater makes before it installs a build.
signed() { # file
	have openssl || die "openssl is needed to check the download's signature"
	base64 -d <<< "$sig" > "$TMP/sig.bin" 2> /dev/null || return 1
	{
		printf '\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00'
		base64 -d <<< "$REX_UPDATE_KEY"
	} > "$TMP/key.der"
	openssl pkeyutl -verify -pubin -keyform DER -inkey "$TMP/key.der" -rawin \
		-in "$1" -sigfile "$TMP/sig.bin" > /dev/null 2>&1
}

install_app() {
	note "downloading $(basename "$url") ($((size / 1048576)) MB)"
	if [ -t 2 ]; then
		curl -fL --progress-bar "$url" -o "$TMP/rex.exe"
	else
		curl -fsSL "$url" -o "$TMP/rex.exe"
	fi
	[ "$(stat -c %s "$TMP/rex.exe")" = "$size" ] || die "download size does not match the appcast"
	signed "$TMP/rex.exe" || die "build $build is not signed with Superlogical's update key; not installed"
	mkdir -p "$APPDIR"
	# A running app keeps the old file open; the new one is used on its next start.
	mv -f "$TMP/rex.exe" "$APPDIR/rex.exe"
	echo "$build" > "$DATA/build"
	ok "build $build (signature checked)"
}

notify() {
	have notify-send && notify-send -a Rex -i rex-desktop Rex "$1" 2> /dev/null || true
}

# Run by rex-desktop-update.timer: no sudo, no questions, app only.
update_app() {
	[ -f "$DATA/build" ] || die "Rex for Windows is not installed; run the installer first"
	read_appcast
	if app_current; then
		ok "build $build is current"
		exit 0
	fi
	if [ -n "$need" ] && ! version_ge "$(rex_version)" "$need"; then
		have_v=$(rex_version || true)
		warn "build $build needs rex $need; this machine has ${have_v:-no rex}"
		notify "A new Rex build needs rex $need. Run rex-desktop update to get both."
		exit 0
	fi
	install_app
	if pgrep -x rex.exe > /dev/null; then
		notify "Rex build $build is installed. Quit and reopen Rex to use it."
	fi
	exit 0
}

uninstall() {
	step "Removing Rex for Windows"
	if [ -f "$UNITS/rex-desktop-update.timer" ]; then
		systemctl --user disable --now rex-desktop-update.timer > /dev/null 2>&1 || true
		rm -f "$UNITS/rex-desktop-update.timer" "$UNITS/rex-desktop-update.service"
		systemctl --user daemon-reload 2> /dev/null || true
	fi
	pkill -f 'rex-bridge.exe' 2> /dev/null || true
	[ -d "$PREFIX" ] && have wineserver && WINEPREFIX=$PREFIX wineserver -k 2> /dev/null || true
	rm -rf "$DATA"
	rm -f "$BIN/rex-desktop" "$APPS/rex-desktop.desktop"
	rm -f "$ICONS"/*/apps/rex-desktop.png
	have update-desktop-database && update-desktop-database -q "$APPS" 2> /dev/null || true
	ok "removed the app, its Wine prefix, launcher and update timer"
	note "the Linux rex server and system packages are left installed"
	exit 0
}

case ${1:-} in
--uninstall) uninstall ;;
--update-app) update_app ;;
--help | -h)
	sed -n '2,8p' "${BASH_SOURCE[0]:-/dev/null}" 2> /dev/null | sed 's/^# \{0,1\}//'
	exit 0
	;;
'') ;;
*) die "unknown option: $1" ;;
esac

# --- checks --------------------------------------------------------------

[ "$(uname -s)" = Linux ] || die "this is for Linux"
[ "$(uname -m)" = x86_64 ] || die "Rex for Windows ships for x86-64 only (this is $(uname -m))"
[ "$(id -u)" -ne 0 ] || die "run this as your own user, not root; it uses sudo when it needs to"
have curl || die "curl is required"

SUDO=
need_root() {
	[ -n "$SUDO" ] && return 0
	have sudo || die "installing packages needs sudo"
	if ! sudo -n true 2> /dev/null; then
		note "sudo needs your password to install packages"
		sudo -v < /dev/tty || die "sudo failed"
	fi
	SUDO=sudo
}

. /etc/os-release 2> /dev/null || true
PM=
if have apt-get; then PM=apt; elif have dnf; then PM=dnf; elif have pacman; then PM=pacman; elif have zypper; then PM=zypper; fi

apt_install() {
	$SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y -q "$@" > "$TMP/pm.log" 2>&1 && return 0
	# Stale package lists are the usual reason; refresh once and retry.
	apt_update
	$SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y -q "$@" > "$TMP/pm.log" 2>&1
}

pm_install() {
	[ $# -gt 0 ] || return 0
	need_root
	note "installing $*"
	case $PM in
	apt) apt_install --no-install-recommends "$@" ;;
	dnf) $SUDO dnf install -y -q "$@" > "$TMP/pm.log" 2>&1 ;;
	pacman) $SUDO pacman -S --needed --noconfirm "$@" > "$TMP/pm.log" 2>&1 ;;
	zypper) $SUDO zypper -n -q install "$@" > "$TMP/pm.log" 2>&1 ;;
	*) die "no supported package manager; install $* yourself and run this again" ;;
	esac || {
		tail -20 "$TMP/pm.log" >&2
		die "package install failed"
	}
}

# A broken third-party repository fails `apt-get update` as a whole, but the
# lists we need are usually fine, so warn and carry on.
apt_updated=
apt_update() {
	[ -n "$apt_updated" ] && return 0
	need_root
	if ! $SUDO apt-get update -q --allow-releaseinfo-change > "$TMP/apt.log" 2>&1; then
		warn "apt-get update reported errors from some repositories (continuing):"
		grep -E '^(E|Err):' "$TMP/apt.log" | sed 's/^/      /' | head -5 >&2
	fi
	apt_updated=1
}

wine_major() {
	local v
	v=$(wine --version 2> /dev/null) || return 1
	v=${v#wine-}
	echo "${v%%.*}"
}

# --- packages ------------------------------------------------------------

step "Checking dependencies"

if have wine && [ "$(wine_major || echo 0)" -ge 10 ]; then
	ok "$(wine --version)"
else
	have wine && note "$(wine --version) is too old, need 10 or newer"
	case $PM in
	apt)
		need_root
		# WineHQ's own builds; distro Wine is often too old.
		if [ -n "${UBUNTU_CODENAME:-}" ]; then
			distro=ubuntu codename=$UBUNTU_CODENAME
		else
			distro=debian codename=${VERSION_CODENAME:-}
		fi
		if [ -n "$codename" ] && curl -fsI "https://dl.winehq.org/wine-builds/$distro/dists/$codename/winehq-$codename.sources" > /dev/null 2>&1; then
			note "adding the WineHQ repository for $codename"
			$SUDO dpkg --add-architecture i386
			$SUDO mkdir -pm755 /etc/apt/keyrings
			curl -fsSL https://dl.winehq.org/wine-builds/winehq.key | $SUDO gpg --dearmor --yes -o /etc/apt/keyrings/winehq-archive.key
			$SUDO curl -fsSL -o "/etc/apt/sources.list.d/winehq-$codename.sources" \
				"https://dl.winehq.org/wine-builds/$distro/dists/$codename/winehq-$codename.sources"
			apt_updated=
			apt_update
			note "installing winehq-stable (a few hundred MB)"
			apt_install --install-recommends winehq-stable || {
				tail -20 "$TMP/pm.log" >&2
				die "installing winehq-stable failed"
			}
		else
			apt_update
			$SUDO dpkg --add-architecture i386
			apt_updated=
			apt_update
			pm_install wine wine64
		fi
		;;
	dnf) pm_install wine ;;
	pacman) pm_install wine ;;
	zypper) pm_install wine ;;
	*) die "install Wine 10 or newer, then run this again" ;;
	esac
	[ "$(wine_major || echo 0)" -ge 10 ] || die "Wine 10 or newer is needed; got $(wine --version 2> /dev/null || echo none)"
	ok "$(wine --version)"
fi

missing=()
have socat || missing+=(socat)
have openssl || missing+=(openssl)
have fc-list || missing+=(fontconfig)
if ! fc-list 2> /dev/null | grep -iE 'JetBrains ?Mono|DejaVu Sans Mono' > /dev/null; then
	case $PM in
	apt) missing+=(fonts-jetbrains-mono fonts-dejavu-core) ;;
	dnf) missing+=(jetbrains-mono-fonts-all dejavu-sans-mono-fonts dejavu-sans-fonts) ;;
	pacman) missing+=(ttf-jetbrains-mono ttf-dejavu) ;;
	zypper) missing+=(jetbrains-mono-fonts dejavu-fonts) ;;
	esac
fi
if ! have wrestool || ! have icotool; then missing+=(icoutils); fi
[ ${#missing[@]} -gt 0 ] && pm_install "${missing[@]}"
ok "socat, openssl, fonts, icoutils"

# Rendering: Wine's own Direct3D 11 runs on OpenGL and burns half a core just
# blinking the cursor. DXVK runs it on Vulkan; it needs a real Vulkan GPU.
if ! have vulkaninfo; then
	case $PM in
	apt) vk=(vulkan-tools libvulkan1 mesa-vulkan-drivers) ;;
	dnf) vk=(vulkan-tools vulkan-loader mesa-vulkan-drivers) ;;
	pacman) vk=(vulkan-tools vulkan-icd-loader) ;;
	zypper) vk=(vulkan-tools libvulkan1) ;;
	*) vk=() ;;
	esac
	(pm_install "${vk[@]}") || warn "could not install Vulkan tools; using Wine's slower renderer"
fi
vk_gpu=
if have vulkaninfo; then
	vk_gpu=$(vulkaninfo --summary 2> /dev/null | awk '
		/deviceType/ { real = $0 ~ /(INTEGRATED|DISCRETE|VIRTUAL)_GPU/ }
		/deviceName/ && real && !name { name = $0; sub(/.*= */, "", name) }
		END { print name }') || true # exits 1 with no Vulkan driver at all
fi

# --- the Linux Rex server ------------------------------------------------

step "Checking the Linux Rex server"

# The server has to be at least the Rex release the app was built from.
read_appcast
rex_ok() {
	have rex || return 1
	rex __internal --help 2> /dev/null | grep -q dial-stdio || return 1
	[ -z "$need" ] || version_ge "$(rex_version)" "$need"
}

# The Windows app ships on the preview channel; match it.
install_rex() {
	if [ "$PM" = apt ] && [ -f /etc/apt/sources.list.d/rex.sources ]; then
		need_root
		if ! grep -qE '^Suites:[[:space:]]*preview' /etc/apt/sources.list.d/rex.sources; then
			note "moving Superlogical's apt repository to the preview channel"
			$SUDO sed -i -E 's/^Suites:.*/Suites: preview/' /etc/apt/sources.list.d/rex.sources
			apt_updated=
		fi
		apt_update
		note "upgrading rex from Superlogical's apt repository"
		apt_install rex && return 0
	fi
	if have sudo; then
		need_root
		note "running Superlogical's installer (preview channel)"
		curl -fsSL "$REX_INSTALL" | sh -s -- --channel preview > "$TMP/rex.log" 2>&1 && return 0
		warn "Superlogical's installer failed; installing rex for this account instead"
		sed 's/^/      /' "$TMP/rex.log" | tail -5 >&2
	fi
	curl -fsSL "$REX_INSTALL" | sh -s -- --user --channel preview > "$TMP/rex.log" 2>&1 || {
		tail -20 "$TMP/rex.log" >&2
		die "the Rex installer failed"
	}
	export PATH="$HOME/.local/bin:$PATH"
}

if rex_ok; then
	ok "rex $(rex_version)"
else
	have rex && note "rex $(rex_version) is older than the app needs (${need:-a build with dial-stdio})"
	install_rex
	hash -r
	rex_ok || die "rex $(rex_version) is still older than ${need}; see https://www.superlogical.com/rex/docs/linux/installation"
	ok "rex $(rex_version)"
fi

# A server started before an upgrade keeps running the old build.
(
	unset REX_SERVER REX_SESSION REX_BLOCK REX_CLIENT
	have_v=$(rex version 2> /dev/null | head -1 | awk '{print $2}')
	run_v=$(rex server status --autostart=false 2> /dev/null | awk '/^version:/ {print $2}') || true
	if [ -n "$run_v" ] && [ "$run_v" != "$have_v" ]; then
		warn "the running server is $run_v but rex is now $have_v"
		sessions=$(rex ls --autostart=false 2> /dev/null | tail -n +2 | wc -l)
		if ask "restart the Rex server now? ($sessions session(s); programs running in them will stop, the sessions come back)"; then
			if systemctl --user is-active -q rex.service 2> /dev/null; then
				systemctl --user daemon-reload
				systemctl --user restart rex.service
			else
				rex server stop > /dev/null 2>&1 || true
				rex server start > /dev/null
			fi
			ok "restarted the server on $have_v"
		else
				note "left it running; new tabs may fail until you restart it (rex server stop && rex server start)"
		fi
	else
		ok "server ready"
	fi
)

# --- Wine prefix ---------------------------------------------------------

step "Setting up the Wine prefix"
mkdir -p "$DATA"
fetch_helper rex-fonts "$DATA/rex-fonts"
chmod 755 "$DATA/rex-fonts"
sh "$DATA/rex-fonts" "$DATA" "$APPDIR/config.ini" || warn "could not build Wine's font list; Rex will start slower"
wine_env
if [ ! -f "$PREFIX/system.reg" ]; then
	note "first run of Wine takes a minute"
	wineboot -u > "$TMP/wineboot.log" 2>&1 || {
		tail -20 "$TMP/wineboot.log" >&2
		die "wineboot failed"
	}
	wineserver -w
	# Born with rex-fonts' set, so there is nothing older to forget.
	[ -f "$DATA/fonts.conf" ] && touch "$DATA/fonts.purged"
fi
ok "$PREFIX"

# Text size: XWayland under Hyprland with force_zero_scaling hands us real
# pixels, so Wine has to scale. Elsewhere follow Xft.dpi.
# Only touched when we can tell, so an update run over ssh keeps the setting.
dpi=
if have hyprctl && [ -n "${HYPRLAND_INSTANCE_SIGNATURE:-}" ]; then
	dpi=96
	# "int: 1" before Hyprland 0.55, "bool: true" after
	if hyprctl getoption xwayland:force_zero_scaling 2> /dev/null | grep -qE '^(int: 1|bool: true)$'; then
		scale=$(hyprctl monitors 2> /dev/null | awk '/scale:/ {print $2}' | sort -rn | head -1)
		[ -n "$scale" ] && dpi=$(awk -v s="$scale" 'BEGIN { printf "%d", 96 * s + 0.5 }')
	fi
elif have xrdb && [ -n "${DISPLAY:-}" ]; then
	dpi=$(xrdb -query 2> /dev/null | awk '/^Xft.dpi:/ {print int($2)}')
fi
if [ -n "$dpi" ]; then
	wine reg add 'HKCU\Control Panel\Desktop' /v LogPixels /t REG_DWORD /d "$dpi" /f > /dev/null 2>&1 || true
	ok "text scaled for $dpi dpi"
fi

# Light or dark: Rex's "auto" theme reads Windows' setting, which a new prefix
# doesn't have, so Rex can flip to light on a dark desktop. Copy the desktop's.
scheme=
have gsettings && scheme=$(gsettings get org.gnome.desktop.interface color-scheme 2> /dev/null || true)
case $scheme in
	*dark*) light=0 ;;
	*light*) light=1 ;;
	*) light= ;;
esac
if [ -n "$light" ]; then
	for v in AppsUseLightTheme SystemUsesLightTheme; do
		wine reg add 'HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize' \
			/v "$v" /t REG_DWORD /d "$light" /f > /dev/null 2>&1 || true
	done
	ok "$([ "$light" = 0 ] && echo dark || echo light) theme, like the desktop"
fi

# --- helpers -------------------------------------------------------------

step "Installing the Linux bridge"
fetch_helper rexwine.exe "$TMP/rexwine.exe"
fetch_helper rex-ssh "$TMP/rex-ssh"
got=$(sha256sum "$TMP/rexwine.exe" | awk '{print $1}')
[ "$got" = "$REXWINE_SHA256" ] || die "rexwine.exe checksum mismatch ($got)"
install -m 755 "$TMP/rexwine.exe" "$WINDIR/ssh.exe"
install -m 755 "$TMP/rexwine.exe" "$WINDIR/rex-bridge.exe"
install -m 755 "$TMP/rex-ssh" "$WINDIR/rex-ssh"
ok "Rex's local server is the Linux one; ssh:// hosts use your ssh"

# --- renderer ------------------------------------------------------------

step "Setting up rendering"
if [ -n "$vk_gpu" ]; then
	dxvk_dir=$DATA/dxvk-$DXVK_VERSION
	if [ ! -f "$dxvk_dir/x64/d3d11.dll" ]; then
		curl -fsSL "https://github.com/doitsujin/dxvk/releases/download/v$DXVK_VERSION/dxvk-$DXVK_VERSION.tar.gz" -o "$TMP/dxvk.tgz" ||
			die "could not download DXVK $DXVK_VERSION"
		got=$(sha256sum "$TMP/dxvk.tgz" | awk '{print $1}')
		[ "$got" = "$DXVK_SHA256" ] || die "DXVK checksum mismatch ($got)"
		tar -xzf "$TMP/dxvk.tgz" -C "$DATA"
	fi
	install -m 644 "$dxvk_dir/x64/d3d11.dll" "$dxvk_dir/x64/dxgi.dll" "$WINDIR/system32/"
	echo dxvk > "$DATA/renderer"
	ok "DXVK $DXVK_VERSION on $vk_gpu"
else
	echo wined3d > "$DATA/renderer"
	# Fedora's wine-dxvk points Wine's own d3d11 and dxgi at DXVK through
	# alternatives, so even the builtin DLLs need Vulkan and Rex crashes at
	# start. With no Vulkan driver DXVK can't work for anything, so switch back.
	if have alternatives; then
		for g in d3d11 dxgi; do
			cur=$(readlink -f "/etc/alternatives/wine-$g(x86-64)" 2> /dev/null) || continue
			case $cur in */dxvk-$g.dll) ;; *) continue ;; esac
			need_root
			$SUDO alternatives --set "wine-$g(x86-64)" "${cur%/*}/wine-$g.dll" > /dev/null ||
				warn "could not point wine-$g back at Wine's own DLL; Rex may crash at start"
		done
	fi
	note "no Vulkan GPU found, so rendering stays on Wine's OpenGL path (slower)"
fi

# --- the app -------------------------------------------------------------

step "Installing Rex for Windows"
if app_current; then
	ok "build $build is current"
else
	install_app
fi

# Settings. config.ini is Rex's own file; set only what Wine needs and only
# while it is still the default, so later changes in the app stick.
# Read once: with pipefail, fc-list | grep -q fails whenever grep stops early.
font_families=$(fc-list : family 2> /dev/null | tr ',' '\n' || true)
font_installed() { grep -qixF -- "$1" <<< "$font_families"; }
pick_font() { # candidates...
	local f
	for f in "$@"; do
		font_installed "$f" && { echo "$f"; return 0; }
	done
	return 0
}
mono=$(pick_font "JetBrains Mono" "Cascadia Mono" "DejaVu Sans Mono" "Liberation Mono" "Noto Sans Mono")
ui=$(pick_font "Inter" "Noto Sans" "Cantarell" "DejaVu Sans" "Liberation Sans")
emoji=$(pick_font "Noto Color Emoji" "DejaVu Sans")
emoji=${emoji:-DejaVu Sans}
cfg=$APPDIR/config.ini
# A fresh install has no config.ini until Rex first runs.
mkdir -p "$APPDIR"
[ -f "$cfg" ] || : > "$cfg"
set_default() { # section key value
	local sec=$1 key=$2 val=$3
	if grep -qE "^[[:space:]]*${key}[[:space:]]*=" "$cfg"; then
		return
	elif grep -qE "^#[[:space:]]*${key}[[:space:]]*=" "$cfg"; then
		sed -i -E "0,/^#[[:space:]]*${key}[[:space:]]*=.*/s//$key = $val/" "$cfg"
	elif [ -z "$sec" ]; then
		{ printf '%s = %s\n' "$key" "$val"; cat "$cfg"; } > "$cfg.new" && mv "$cfg.new" "$cfg"
	elif grep -qF "[$sec]" "$cfg"; then
		sed -i "/^\[$sec\]/a $key = $val" "$cfg"
	else
		printf '\n[%s]\n%s = %s\n' "$sec" "$key" "$val" >> "$cfg"
	fi
}
# A family Wine can't find renders as blank text, all over the window chrome
# and Settings, so a font that has gone missing is replaced too.
set_font() { # key value
	local cur
	cur=$(sed -nE "s/^[[:space:]]*$1[[:space:]]*=[[:space:]]*([^#]*[^#[:space:]]).*/\1/p" "$cfg" | head -1)
	if [ -n "$cur" ] && ! font_installed "$cur"; then
		note "$1 \"$cur\" isn't installed; using $2"
		sed -i -E "/^[[:space:]]*$1[[:space:]]*=/d" "$cfg"
	fi
	set_default "" "$1" "$2"
}
[ -n "$mono" ] && [ -n "$ui" ] || die "no usable fonts found (fc-list shows none of the usual families)"
set_font font_family "$mono"
set_font ui_font_family "$ui"
set_default "" fallback_fonts "$emoji, DejaVu Sans"
# Rex's 12 is points at 96 dpi on Windows (16px) but 12px on macOS, so it comes
# out a third bigger than the Mac app and most Linux terminals; 10 matches them.
set_default "" font_size 10
set_default updates check_automatically false
set_default win32 show_tray_icon false
set_default win32 minimize_to_tray_on_quit false
ok "fonts: $mono, $ui"

# The app thinks the Linux server is its local Windows one, so by default it
# asks for powershell.exe in new tabs and lists cmd, PowerShell and WSL. Point
# it at the login shell instead. This block is rewritten on every run.
login_shell=$(getent passwd "$WINEUSER" 2> /dev/null | cut -d: -f7)
[ -x "${login_shell:-}" ] || login_shell=${SHELL:-/bin/bash}
[ -x "$login_shell" ] || login_shell=/bin/sh
sed -i '/^# >>> rex-linux/,/^# <<< rex-linux/d' "$cfg"
[ -z "$(tail -c1 "$cfg")" ] || echo >> "$cfg"
user_default=
grep -qE '^[[:space:]]*default_shell[[:space:]]*=[[:space:]]*[^#[:space:]]' "$cfg" && user_default=1
# Rex for Windows reads "super" as Ctrl, so its Cmd shortcuts land on plain
# Ctrl+D, Ctrl+K, Ctrl+P, Ctrl+V and so on, which the shell and vim need. Move
# them to Ctrl+Shift and Ctrl+Alt, as Linux terminals and rex-rune do. A key
# already set in config.ini is left alone.
linux_keys='session_picker = ctrl+shift+k
terminal_clear = ctrl+alt+shift+k
favorite_picker = ctrl+shift+g
goto_folder = ctrl+alt+shift+g
goto_anything = ctrl+shift+o
adaptive_color_palette_toggle = ctrl+alt+shift+o
pane_split:right = ctrl+shift+d
pane_split:down = ctrl+alt+d
terminal_find = ctrl+shift+f
tab_picker = ctrl+alt+shift+f
window_new = ctrl+alt+shift+n
pane_next = ctrl+alt+]
pane_prev = ctrl+alt+[
pane_focus_move:left = ctrl+alt+left
pane_focus_move:right = ctrl+alt+right
pane_focus_move:up = ctrl+alt+up
pane_focus_move:down = ctrl+alt+down
sidebar_toggle = ctrl+shift+b
activity_toggle = ctrl+shift+.
terminal_copy = ctrl+shift+c
terminal_paste = ctrl+shift+v, shift+insert'
{
	echo '# >>> rex-linux: written by install.sh, replaced on every update'
	echo '[]'
	[ -n "$user_default" ] || echo 'default_shell = login'
	echo '[shells.login]'
	echo "name    = $(basename "$login_shell")"
	echo "command = $login_shell -l"
	for id in cmd powershell wsl cmd_admin powershell_admin wsl_admin; do
		printf '[shells.%s]\ndisabled = true\n' "$id"
	done
	echo '[keybinds]'
	while IFS= read -r line; do
		key=${line%% =*}
		grep -qE "^[[:space:]]*(keybinds\.)?${key//[][.]/\\&}[[:space:]]*=" "$cfg" || echo "$line"
	done <<< "$linux_keys"
	echo '[]'
	echo '# <<< rex-linux'
} >> "$cfg"
ok "new tabs open $login_shell; shortcuts moved off plain Ctrl"

# --- launcher ------------------------------------------------------------

step "Adding the launcher"
mkdir -p "$BIN" "$APPS"
cat > "$BIN/rex-desktop" << EOF
#!/bin/sh
# Starts Rex for Windows under Wine. Made by rex-linux's install.sh.
export WINEPREFIX='$PREFIX' WINEDEBUG=-all
export WINEDLLOVERRIDES='winemenubuilder.exe=d;mscoree=;mshtml='
# DXVK unless the installer found no Vulkan GPU or REX_DESKTOP_WINED3D=1.
if [ "\$(cat '$DATA/renderer' 2> /dev/null)" = dxvk ] && [ -z "\${REX_DESKTOP_WINED3D-}" ]; then
	WINEDLLOVERRIDES="\$WINEDLLOVERRIDES;d3d11,dxgi=n"
	export DXVK_LOG_LEVEL=none
else
	WINEDLLOVERRIDES="\$WINEDLLOVERRIDES;d3d11,dxgi=b"
fi
unset REX_SERVER REX_SESSION REX_BLOCK REX_CLIENT REX_RUNTIME_DIR
export PATH="\$HOME/.local/bin:\$PATH"
case \${1-} in
update) exec bash -c "\$(curl -fsSL '$REPO_RAW/install.sh')" ;;
uninstall) exec bash -c "\$(curl -fsSL '$REPO_RAW/install.sh')" -- --uninstall ;;
stop) pkill -f 'rex-bridge.exe' ; pkill -x rex.exe ; exit 0 ;;
esac
bridge='$WINDIR/rex-bridge.exe'
# The login shell's path was fixed at install time. If it has gone (a home
# moved to another distro, /bin/bash on NixOS), Rex falls back to asking the
# server for powershell.exe and every new tab fails, so point it at the
# current login shell.
cfg='$APPDIR/config.ini'
cur=\$(sed -n '/^# >>> rex-linux/,/^# <<< rex-linux/{/^\[shells\.login\]/,/^command/s/^command[[:space:]]*=[[:space:]]*\([^[:space:]]*\).*/\1/p}' "\$cfg" 2> /dev/null)
if [ -n "\$cur" ] && [ ! -x "\$cur" ]; then
	sh=\$(getent passwd "\$(id -un)" 2> /dev/null | cut -d: -f7)
	[ -x "\${sh:-}" ] || sh=\$(command -v bash || command -v sh)
	[ -n "\$sh" ] && sed -i "/^# >>> rex-linux/,/^# <<< rex-linux/s|^command[[:space:]]*=[[:space:]]*\$cur |command = \$sh |" "\$cfg"
fi
# Fonts: Wine sees only rex-fonts' set (see that script for why). While Rex is
# closed, rebuild it if fonts changed, and once, stop Wine to make it forget
# the fonts it registered before.
if ! pgrep -x rex.exe > /dev/null; then
	sh '$DATA/rex-fonts' '$DATA' '$APPDIR/config.ini' 2> /dev/null || true
	if [ -f '$DATA/fonts.conf' ] && [ ! -f '$DATA/fonts.purged' ]; then
		pkill -f 'rex-bridge\.exe'
		wineserver -k 2> /dev/null
		wineserver -w 2> /dev/null
		sh '$DATA/rex-fonts' --purge '$PREFIX' && touch '$DATA/fonts.purged'
	fi
fi
if [ -f '$DATA/fonts.conf' ]; then export FONTCONFIG_FILE='$DATA/fonts.conf'; fi
# The Linux server, started if it isn't running, and its socket.
endpoint() { rex server status --autostart=false 2> /dev/null | sed -n 's|^endpoint: unix://||p'; }
sock=\$(endpoint)
if [ -z "\$sock" ]; then
	rex server start > /dev/null 2>&1
	sock=\$(endpoint)
fi
# The bridge serves the pipe Rex looks for its local server on. One older
# than the installed rex-bridge.exe is replaced, but only while Rex is closed.
running=\$(pgrep -f 'rex-bridge\.exe --ready' | head -1)
if [ -n "\$running" ] && ! pgrep -x rex.exe > /dev/null; then
	started=\$((\$(date +%s) - \$(ps -o etimes= -p "\$running")))
	if [ "\$(stat -c %Y "\$bridge")" -gt "\$started" ]; then
		pkill -f 'rex-bridge\.exe'
		running=
		sleep 0.2
	fi
fi
if [ -z "\$running" ]; then
	ready=\${XDG_RUNTIME_DIR:-/tmp}/rex-desktop.\$(id -u).ready
	rm -f "\$ready"
	setsid wine "\$bridge" --ready "\$ready" \${sock:+--socket "\$sock"} >> '$DATA/bridge.log' 2>&1 < /dev/null &
	i=0
	while [ ! -e "\$ready" ] && [ \$i -lt 150 ]; do sleep 0.05; i=\$((i + 1)); done
	rm -f "\$ready"
fi
cd '$APPDIR' && exec wine rex.exe "\$@" > '$DATA/app.log' 2>&1
EOF
chmod 755 "$BIN/rex-desktop"

icon=rex-desktop
if have wrestool && have icotool; then
	if wrestool -x -t 14 "$APPDIR/rex.exe" > "$TMP/rex.ico" 2> /dev/null && [ -s "$TMP/rex.ico" ]; then
		icotool -x -o "$TMP" "$TMP/rex.ico" 2> /dev/null || true
		for f in "$TMP"/rex_*_*x*x32.png; do
			[ -f "$f" ] || continue
			s=$(basename "$f" | sed -E 's/.*_([0-9]+)x[0-9]+x32\.png/\1/')
			mkdir -p "$ICONS/${s}x$s/apps"
			cp "$f" "$ICONS/${s}x$s/apps/rex-desktop.png"
		done
	fi
fi
cat > "$APPS/rex-desktop.desktop" << EOF
[Desktop Entry]
Type=Application
Name=Rex
GenericName=Terminal
Comment=Rex terminal and multiplexer (Windows app under Wine)
Exec=$BIN/rex-desktop
Icon=$icon
Terminal=false
Categories=System;TerminalEmulator;
StartupWMClass=rex.exe
EOF
have update-desktop-database && update-desktop-database -q "$APPS" 2> /dev/null || true
ok "rex-desktop and a Rex entry in your app launcher"

# A copy of this script checks Superlogical's feed every six hours and
# installs a newer signed build. It never runs code fetched from this repo.
fetch_helper install.sh "$DATA/install.sh"
if have systemctl && systemctl --user show-environment > /dev/null 2>&1; then
	mkdir -p "$UNITS"
	cat > "$UNITS/rex-desktop-update.service" << EOF
[Unit]
Description=Update Rex for Windows from Superlogical's update feed
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
Environment=PATH=%h/.local/bin:/usr/local/bin:/usr/bin:/bin
ExecStart=/usr/bin/env bash "$DATA/install.sh" --update-app
EOF
	cat > "$UNITS/rex-desktop-update.timer" << EOF
[Unit]
Description=Check for Rex for Windows updates

[Timer]
OnCalendar=00/6:00
RandomizedDelaySec=30min
Persistent=true

[Install]
WantedBy=timers.target
EOF
	systemctl --user daemon-reload
	systemctl --user enable --now rex-desktop-update.timer > /dev/null 2>&1 &&
		ok "new app builds install themselves (rex-desktop-update.timer, every 6 hours)" ||
		warn "could not start the update timer; rex-desktop update still works"
else
	note "no systemd user session, so no update timer; run rex-desktop update now and then"
fi
case ":$PATH:" in *":$BIN:"*) ;; *) warn "$BIN is not on your PATH" ;; esac

printf '\n%sDone.%s Open %sRex%s from your launcher, or run %srex-desktop%s.\n' "$G$B" "$N" "$B" "$N" "$B" "$N"
printf '%sUpdate: rex-desktop update   Remove: rex-desktop uninstall%s\n' "$D" "$N"
