package vmguest

import (
	"strings"
)

func renderGitConf(v validated) string {
	var b strings.Builder
	b.WriteString("# " + marker + "\n")
	b.WriteString("# Settings below apply to github.com and the listed owners only.\n")
	b.WriteString("# The proxy password is not stored here: git asks the credential helper for it.\n")
	for _, o := range v.owners {
		b.WriteString("[http \"https://github.com/" + o + "/\"]\n")
		b.WriteString("\tproxy = http://" + o + "@" + v.hostPort + "\n")
		b.WriteString("\tsslCAInfo = " + v.CA + "\n")
		b.WriteString("[url \"https://github.com/" + o + "/\"]\n")
		b.WriteString("\tinsteadOf = git@github.com:" + o + "/\n")
		b.WriteString("\tinsteadOf = ssh://git@github.com/" + o + "/\n")
	}
	b.WriteString("[credential \"http://" + v.hostPort + "\"]\n")
	b.WriteString("\thelper = " + v.GitCredential + "\n")
	return b.String()
}

const valueGuard = `case $token in
	''|*[!A-Za-z0-9._~-]*) echo "keylatch: the token file has an unexpected format" >&2; exit 1 ;;
esac
`

func renderCredentialHelper(v validated) string {
	return strings.NewReplacer("@TOKEN@", v.Token, "@GUARD@", valueGuard, "@MARKER@", marker).Replace(`#!/bin/sh
# @MARKER@
# git credential helper for the proxy password. It reads the token file each
# time, so a replaced token needs no other change.
[ "$1" = get ] || exit 0
IFS= read -r token < '@TOKEN@' || { echo "keylatch: cannot read the token file" >&2; exit 1; }
@GUARD@printf 'password=%s\n' "$token"
`)
}

func renderGHWrapper(v validated) string {
	var owners strings.Builder
	for _, o := range v.owners {
		owners.WriteString("\t" + strings.ToLower(o) + ") printf '%s\\n' " + o + " ;;\n")
	}
	return strings.NewReplacer(
		"@MARKER@", marker, "@TOKEN@", v.Token, "@GH@", v.ghPath, "@CA@", v.CA,
		"@HOSTPORT@", v.hostPort, "@OWNERS@", owners.String(), "@GUARD@", valueGuard,
		"@SINGLE@", singleOwner(v),
	).Replace(`#!/bin/sh
# @MARKER@
# Runs gh through the local proxy as the account that owns the repository:
# from -R/--repo, GH_REPO, the repository named by "gh api" or "gh repo", or the
# origin remote. The token is read from its file on every run.
known() {
	case $(printf '%s' "$1" | LC_ALL=C tr 'A-Z' 'a-z') in
@OWNERS@	esac
}

owner_of() {
	v=$1
	case $v in
		https://github.com/*|http://github.com/*) v=${v#*://github.com/} ;;
		ssh://git@github.com/*) v=${v#ssh://git@github.com/} ;;
		git@github.com:*) v=${v#git@github.com:} ;;
		github.com/*) v=${v#github.com/} ;;
	esac
	printf '%s\n' "${v%%/*}"
}

spec=
expect=
for a in "$@"; do
	if [ -n "$expect" ]; then spec=$a; break; fi
	case $a in
		--) break ;;
		-R|--repo) expect=1 ;;
		--repo=*) spec=${a#--repo=}; break ;;
		-R?*) spec=${a#-R}; break ;;
	esac
done
[ -n "$spec" ] || spec=${GH_REPO-}
if [ -z "$spec" ]; then
	case ${1-} in
		api)
			for a in "$@"; do
				case $a in
					repos/*) spec=${a#repos/}; break ;;
					/repos/*) spec=${a#/repos/}; break ;;
				esac
			done ;;
		repo)
			skip=1
			for a in "$@"; do
				if [ -n "$skip" ]; then skip=; continue; fi
				case $a in
					-*) ;;
					*/*) spec=$a; break ;;
				esac
			done ;;
	esac
fi
if [ -z "$spec" ]; then
	spec=$(git remote get-url origin 2>/dev/null) || spec=
fi

if [ -n "$spec" ]; then
	owner=$(known "$(owner_of "$spec")")
	if [ -z "$owner" ]; then
		echo "keylatch: this VM has no access to the owner of that repository" >&2
		exit 1
	fi
else
	owner=@SINGLE@
	if [ -z "$owner" ]; then
		echo "keylatch: name the repository with -R OWNER/REPO" >&2
		exit 1
	fi
fi

IFS= read -r token < '@TOKEN@' || { echo "keylatch: cannot read the token file" >&2; exit 1; }
@GUARD@
unset http_proxy HTTP_PROXY https_proxy all_proxy ALL_PROXY no_proxy NO_PROXY GITHUB_TOKEN GH_ENTERPRISE_TOKEN GITHUB_ENTERPRISE_TOKEN
HTTPS_PROXY="http://$owner:$token@@HOSTPORT@"
GH_HOST=github.com
GH_TOKEN=keylatch-placeholder
SSL_CERT_FILE='@CA@'
export HTTPS_PROXY GH_HOST GH_TOKEN SSL_CERT_FILE
exec '@GH@' "$@"
`)
}

func singleOwner(v validated) string {
	if len(v.owners) == 1 {
		return "'" + v.owners[0] + "'"
	}
	return "''"
}
