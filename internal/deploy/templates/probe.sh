# Prints "<key> <value>" lines.
set -eu
. /etc/os-release
case " ${ID:-} ${ID_LIKE:-} " in
*" debian "* | *" ubuntu "*) ;;
*)
	echo "princo deploy needs Debian or Ubuntu; this is ${PRETTY_NAME:-${ID:-an unknown system}}" >&2
	exit 1
	;;
esac
echo "arch $(dpkg --print-architecture)"
if [ -f {{.StateFile}} ]; then
	echo "node $(sed -n 's/.*"node":"\([^"]*\)".*/\1/p' {{.StateFile}})"
fi
if [ -e {{.StreamConf}} ]; then
	echo stream
fi
if [ -e {{.SiteConf}} ]; then
	echo site
fi
if [ -e {{.LoopbackUnit}} ]; then
	echo loopback
fi
[ -x {{q .Engine}} ] && echo engine
[ -x {{q .FRP}}/frps ] && [ -x {{q .FRP}}/frpc ] && echo frp
[ -x {{q .Lego}} ] && echo lego
command -v openssl >/dev/null && echo openssl
if bin=$(command -v princo); then
	echo "binary $bin"
	echo "princo $("$bin" version | cut -d' ' -f2)"
	if format=$("$bin" host format 2>/dev/null); then
		echo "format $format"
	fi
fi
{{- range .Certificates}}
chain={{q (print $.CertDir "/" .Name "/fullchain.pem")}} key={{q (print $.CertDir "/" .Name "/key.pem")}}
# One the last bundle brought goes with it.
if ! [ -s "$chain" ] || ! [ -s "$key" ] || grep -qsF "\"$key\"" {{$.StateFile}}; then
	echo missing {{q .Name}}
elif [ -L "$key" ]; then
	echo linked {{q .Name}}
elif command -v openssl >/dev/null; then
	echo sans {{q .Name}} "$(openssl x509 -noout -ext subjectAltName -in "$chain" 2>/dev/null | tail -n +2 | tr -d ' \n')"
fi
{{- end}}
