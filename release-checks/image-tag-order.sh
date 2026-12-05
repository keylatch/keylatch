#!/usr/bin/env bash
# Fails when the release workflow can make a container image reachable under a
# user-facing tag (:<version>, :latest, any tag without an architecture suffix)
# or sign and attest an image before the trivy scan has passed.
#
# Checks, from the parsed workflow and the goreleaser config:
#   - goreleaser pushes only per-architecture staging tags and defines no
#     docker_manifests;
#   - every trivy image step is fatal (--exit-code 1, no continue-on-error, no
#     "|| true");
#   - every step that creates or pushes a tag (imagetools create, docker tag,
#     docker push, docker manifest, --push, build-push-action) and every step
#     that signs or attests an image (cosign sign, cosign attest) has a trivy
#     step before it in the same job, or sits in a job that needs (directly or
#     through other jobs) a job that runs trivy.
# Usage: image-tag-order.sh [<release.yml> [<.goreleaser.yml>]]
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$here/lib.sh"

workflow="${1:-$here/../.github/workflows/release.yml}"
goreleaser="${2:-$here/../.goreleaser.yml}"
[[ -f "$workflow" ]] || die "not a file: $workflow"
[[ -f "$goreleaser" ]] || die "not a file: $goreleaser"
command -v yq >/dev/null || die "yq is required"
command -v jq >/dev/null || die "jq is required"

errors=0
fail() {
  echo "error: $*" >&2
  errors=$((errors + 1))
}

# goreleaser: staging tags only.
gr=$(yq -o=json '.' "$goreleaser")
if [[ "$(jq '(.docker_manifests // []) | length' <<<"$gr")" != 0 ]]; then
  fail "$goreleaser defines docker_manifests, which would publish user-facing tags from the build job"
fi
while IFS= read -r tmpl; do
  [[ "$tmpl" =~ -(amd64|arm64)$ ]] || fail "$goreleaser pushes image tag '$tmpl' without an architecture suffix"
done < <(jq -r '(.dockers // [])[] | .image_templates[]?' <<<"$gr")

wf=$(yq -o=json '.' "$workflow")
tag_re='imagetools[[:space:]]+create|docker[[:space:]]+(image[[:space:]]+)?tag|docker[[:space:]]+push|docker[[:space:]]+manifest[[:space:]]+(create|push)|--push|buildx[[:space:]]+build.*--output[^|]*push=true|crane[[:space:]]+(copy|cp|tag)|skopeo[[:space:]]+copy|oras[[:space:]]+(tag|copy|cp)'
sign_re='cosign[[:space:]]+(sign|attest)([[:space:]]|$)'

# step_text <job> <index>: the run script, without shell comments, plus the
# action reference of a step.
step_text() {
  jq -r --arg j "$1" --argjson i "$2" '.jobs[$j].steps[$i] | ((.run // "") + "\n" + (.uses // ""))' <<<"$wf" |
    sed -e '/^[[:space:]]*#/d' -e 's/[[:space:]]#.*$//'
}

# step_has_key <job> <index> <key>: whether the step sets the key at all.
step_has_key() {
  jq -e --arg j "$1" --argjson i "$2" --arg k "$3" '.jobs[$j].steps[$i] | has($k)' <<<"$wf" >/dev/null
}

archs=$(jq -r '(.dockers // [])[] | .goarch' <<<"$gr" | sort -u | tr '\n' ' ')
[[ -n "${archs// /}" ]] || fail "$goreleaser builds no images"
scanned_archs=""
trivy_jobs=()
while IFS= read -r job; do
  n=$(jq --arg j "$job" '.jobs[$j].steps | length' <<<"$wf")
  has=0
  for ((i = 0; i < n; i++)); do
    text=$(step_text "$job" "$i")
    grep -qE 'trivy[[:space:]]+image' <<<"$text" || continue
    has=1
    grep -qE -- '--exit-code[ =]1([[:space:]\\]|$)' <<<"$text" || fail "$job step $i: trivy scan does not fail the job (--exit-code 1 missing)"
    grep -qE '\|\|[[:space:]]*(true|:)' <<<"$text" && fail "$job step $i: trivy scan failure is ignored"
    sev=$(grep -oE -- '--severity[ =][A-Za-z,]+' <<<"$text" || true)
    { grep -q CRITICAL <<<"$sev" && grep -q HIGH <<<"$sev"; } || fail "$job step $i: trivy scan severity does not include CRITICAL and HIGH"
    grep -qE 'keylatch@' <<<"$text" || fail "$job step $i: trivy scan does not pin the image by digest"
    for key in continue-on-error if; do
      ! step_has_key "$job" "$i" "$key" || fail "$job step $i: trivy scan sets $key"
    done
    for arch in $archs; do
      if grep -qE -- "--platform[ =]linux/${arch}" <<<"$text"; then scanned_archs+=" $arch"; fi
    done
  done
  if ((has)); then
    [[ "$(jq -r --arg j "$job" '.jobs[$j]["continue-on-error"] // false' <<<"$wf")" == false ]] ||
      fail "$job: a job that runs trivy has continue-on-error"
    trivy_jobs+=("$job")
  fi
done < <(jq -r '.jobs | keys[]' <<<"$wf")
((${#trivy_jobs[@]} > 0)) || fail "$workflow has no trivy image scan"
for arch in $archs; do
  [[ "$scanned_archs " == *" $arch "* ]] || fail "no trivy scan for the linux/$arch staging image"
done
# The publish job must wait for every scan.
for t in "${trivy_jobs[@]}"; do
  jq -e --arg t "$t" '.jobs.publish.needs | (if type == "array" then . else [.] end) | index($t) != null' <<<"$wf" >/dev/null ||
    fail "publish does not need the scan job $t"
done

# ancestors <job>: every job it needs, directly or through other jobs.
ancestors() {
  local seen=" " queue=("$1") cur next
  while ((${#queue[@]} > 0)); do
    cur="${queue[0]}"
    queue=("${queue[@]:1}")
    while IFS= read -r next; do
      [[ -z "$next" || "$seen" == *" $next "* ]] && continue
      seen+="$next "
      queue+=("$next")
    done < <(jq -r --arg j "$cur" '.jobs[$j].needs | if . == null then empty elif type == "array" then .[] else . end' <<<"$wf")
  done
  echo "$seen"
}

is_trivy_job() {
  local t
  for t in "${trivy_jobs[@]}"; do [[ "$t" == "$1" ]] && return 0; done
  return 1
}

while IFS= read -r job; do
  anc=$(ancestors "$job")
  gated_by_needs=0
  for a in $anc; do is_trivy_job "$a" && gated_by_needs=1; done
  n=$(jq --arg j "$job" '.jobs[$j].steps | length' <<<"$wf")
  scanned=0
  for ((i = 0; i < n; i++)); do
    text=$(step_text "$job" "$i")
    if grep -qE 'trivy[[:space:]]+image' <<<"$text"; then
      scanned=1
      continue
    fi
    kind=""
    if grep -qE "$tag_re" <<<"$text" || grep -qE '^docker/build-push-action@' <<<"$(jq -r --arg j "$job" --argjson i "$i" '.jobs[$j].steps[$i].uses // ""' <<<"$wf")"; then
      kind="creates or pushes an image tag"
    elif grep -qE "$sign_re" <<<"$text"; then
      kind="signs or attests an image"
    fi
    [[ -n "$kind" ]] || continue
    for key in continue-on-error if; do
      ! step_has_key "$job" "$i" "$key" || fail "$job step $i ($kind) sets $key"
    done
    if grep -qE 'imagetools[[:space:]]+create' <<<"$text" && ! grep -qE 'keylatch@' <<<"$text"; then
      fail "$job step $i builds user-facing tags from tags, not from the scanned digests"
    fi
    ((scanned || gated_by_needs)) || fail "$job step $i $kind before a trivy scan has passed"
  done
done < <(jq -r '.jobs | keys[]' <<<"$wf")

((errors == 0)) || exit 1
echo "image tags and signatures come only after the trivy scan"
