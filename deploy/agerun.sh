# shellcheck shell=bash source-path=SCRIPTDIR
# age with a passphrase file. age 1.2 reads a passphrase from the terminal only, so with --passphrase-file the
# call runs under script(1), which gives it a pseudo-terminal; its output is discarded (it would echo the
# passphrase) and a failure says so without showing it.
_age_pty() { # _age_pty <passphrase file> <times> <age arguments...>
	local pw n=$2 log
	pw=$(head -n1 "$1")
	shift 2
	log=$(mktemp)
	local cmd
	cmd=$(printf '%q ' age "$@")
	local i
	for ((i = 0; i < n; i++)); do printf '%s\n' "$pw"; done | script -qec "$cmd" /dev/null >"$log" 2>&1 || { rm -f "$log"; return 1; }
	rm -f "$log"
}
age_encrypt() { # age_encrypt <in> <out>   (uses PASSF or RECIP)
	local a=()
	if [ -n "$PASSF" ]; then
		_age_pty "$PASSF" 2 -p -o "$2" "$1" || { rm -f "$2"; die "age failed to encrypt"; }
	else
		local r
		for r in "${RECIP[@]}"; do a+=(-r "$r"); done
		age "${a[@]}" -o "$2" "$1" || { rm -f "$2"; die "age failed to encrypt"; }
	fi
}
age_decrypt() { # age_decrypt <in> <out>   (uses RPASS or RIDENT, else asks on the terminal)
	if [ -n "$RIDENT" ]; then age -d -i "$RIDENT" -o "$2" "$1" || die "age could not decrypt $1 with $RIDENT"
	elif [ -n "$RPASS" ]; then _age_pty "$RPASS" 1 -d -o "$2" "$1" || die "age could not decrypt $1 (wrong passphrase?)"
	elif [ -t 0 ]; then age -d -o "$2" "$1" || die "age could not decrypt $1"
	else die "give --passphrase-file or --identity to decrypt $1"; fi
}
