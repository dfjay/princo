set -eu
for dir in {{q .Root}}/*; do
	[ "$dir" = {{q .Keep}} ] || {{with .KeepFRP}}[ "$dir" = {{q .}} ] || {{end}}rm -rf "$dir"
done
for dir in {{q .LegoRoot}}/*; do
	[ "$dir" = {{q .KeepLego}} ] || rm -rf "$dir"
done
if ! [ -e {{q .MonitorTimer}} ]; then
	# Under the lock of a run someone started by hand.
	flock {{q .StateDir}} rm -f {{q .MonitorState}}
fi
if command -v ufw >/dev/null && ufw status | grep -q '^Status: active'; then
	want='{{range .Ports}} {{.}}{{end}} '
	ufw status numbered | sed -n 's|^\[ *\([0-9]*\)\] \([0-9]*/[a-z]*\) .*# princo$|\1 \2|p' | sort -rn | while read -r n r; do
		case "$want" in *" $r "*) ;; *) ufw --force delete "$n" >/dev/null ;; esac
	done
fi
