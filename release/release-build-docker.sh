#!/usr/bin/env bash
# A release lane in the release build shell (release/build-shell.Dockerfile),
# for a host that is not x86_64 Linux, such as macOS with Docker Desktop:
#
#   CHAIN=mainnet IMAGE_VARIANT=prod release/release-build-docker.sh DIST
#   CHAIN=mainnet IMAGE_VARIANT=prod DVT=1 release/release-build-docker.sh DIST
#
# Run it at the root of a clean checkout, as release/release-build.sh. It
# builds the build shell as linux/amd64 and runs release/release-build.sh
# of the checkout in it, with the same arguments and lane settings (CHAIN,
# IMAGE_VARIANT, DVT, RELEASE_BUILDER_IMAGE, RELEASE_BUILDER_ID,
# SOURCE_DATE_EPOCH). The shell talks to the host's Docker through its
# socket, so the lane's own containers run on the host as in a plain lane.
# The shell sets DOCKER_DEFAULT_PLATFORM=linux/amd64 for them: the Docker
# of an arm64 host would run a step that names no platform as arm64.
# Those containers bind-mount paths the shell names, so the shell mounts
# the checkout (and its git folder, for a git worktree), DIST, and its
# temporary folder at the same absolute paths as on the host. It does not
# mount the folder that holds DIST: that may be the caller's home, or a
# folder such as /opt or /usr/local, where the mount would hide the
# shell's own programs. It runs privileged (the Azure policy step needs
# unshare -rn), in its own PID namespace, under an init that passes a
# signal to the lane's process group: Ctrl-C and docker stop end the step
# that runs, and the lane removes its builder. Each run has a new temporary
# HOME, so its buildx knows only the builder this lane makes: the
# stale-builder cleanup of scripts/common.sh finds no builder of another
# run, and no other run finds this one's. The lane removes its builder
# when it ends. A shell run that was killed leaves its BuildKit container
# (docker ps -a --filter name=buildx_buildkit_signer-buildkit- lists it,
# docker rm -f removes it).
# BUILDKIT_BUILDER stays unset; release-build.sh refuses it.
#
# The shell image is built once and found again by its tag, which is made
# from the files it is built from. The wrapper prints the image id, runs
# the shell by that id, and the lane writes it into the fingerprints file
# as a comment line. RELEASE_SHELL_ID, when set, is the id the image must
# have (docker image inspect --format '{{.Id}}'); the wrapper refuses
# another. An image id is local to one Docker: two builds of the same
# files have different ids.
#
# The shell gets the Docker daemon through /var/run/docker.sock on the
# daemon's host. The wrapper does not support a daemon with another socket
# (rootless Docker, Docker Desktop for Linux, a remote DOCKER_HOST).
#
# The host needs Docker with the containerd image store, buildx, and the
# right to run privileged linux/amd64 containers. On macOS: Docker Desktop
# with "Use containerd for pulling and storing images" and "Use Rosetta for
# x86_64/amd64 emulation on Apple Silicon" on, and enough memory for the
# runner builds (8 GB or more for the Docker VM). The checkout, DIST and
# the temporary folder must be in a folder Docker Desktop shares (/Users
# and /private/var/folders by default).
set -euo pipefail
die() { echo "release-build-docker: $*" >&2; exit 1; }
DIST="${1:?usage: release-build-docker.sh DIST}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
[ -z "${BUILDKIT_BUILDER:-}" ] || die "BUILDKIT_BUILDER is set ($BUILDKIT_BUILDER): a release lane makes its own builder; unset BUILDKIT_BUILDER"
ROOT="$(git rev-parse --show-toplevel)" || die "run it in a checkout of tee-signer"
ROOT="$(cd "$ROOT" && pwd -P)"
command -v docker >/dev/null || die "docker not found"
# DIST as release-build.sh takes it (relative to the caller's folder). It
# must exist to be mounted; release-build.sh still checks that it is empty.
case "$DIST" in /*) ;; *) DIST="$PWD/$DIST" ;; esac
mkdir -p "$DIST"
DIST="$(cd "$DIST" && pwd -P)"
# A checkout made by git worktree keeps its git data in the main repo:
# the shell mounts that folder too, at its own path.
mounts=(-v "$ROOT:$ROOT")
gitdir="$(git rev-parse --path-format=absolute --git-common-dir)"
gitdir="$(cd "$gitdir" && pwd -P)"
case "$gitdir/" in "$ROOT"/*) ;; *) mounts+=(-v "$gitdir:$gitdir") ;; esac
TMP="$(mktemp -d)"
TMP="$(cd "$TMP" && pwd -P)"
trap 'rm -rf "$TMP"' EXIT

# The build shell, tagged by the sha256 of the files it is built from.
tag="$(cat "$HERE/build-shell.Dockerfile" "$HERE/build-shell-requirements.txt" | (sha256sum 2>/dev/null || shasum -a 256) | cut -c1-16)"
[ ${#tag} = 16 ] || die "cannot hash $HERE/build-shell.Dockerfile and $HERE/build-shell-requirements.txt"
image="signer-release-build-shell:$tag"
if ! docker image inspect "$image" >/dev/null 2>&1; then
  echo "release-build-docker: building $image (release/build-shell.Dockerfile)" >&2
  # The builder: the docker-driver one of the active Docker context, which
  # buildx names after the context (desktop-linux on Docker Desktop for
  # macOS, default on Linux). Its --load fills the image store that the
  # docker image inspect and docker run of this script read. A builder
  # picked with docker buildx use may be a docker-container one, which
  # loads nothing there. buildx refuses the builder "default" in another
  # context. docker context show follows DOCKER_CONTEXT, and prints
  # default when DOCKER_HOST is set; the builder default then builds on
  # the DOCKER_HOST daemon.
  context="$(docker context show)" && [ -n "$context" ] ||
    die "docker context show failed: cannot name the active Docker context, whose builder builds the build shell"
  docker buildx build --builder "$context" --platform linux/amd64 --load -q \
    -f "$HERE/build-shell.Dockerfile" -t "$image" "$HERE" >/dev/null ||
    die "cannot build the build shell from $HERE/build-shell.Dockerfile"
fi
# The tag is a name that any image can carry: print the id, check it
# against RELEASE_SHELL_ID, and run the shell by id, so a retag of the name
# after this line changes nothing.
shell_id="$(docker image inspect --format '{{.Id}}' "$image")" && [ -n "$shell_id" ] ||
  die "cannot read the id of the build shell image $image"
echo "release-build-docker: build shell image $image ($shell_id)" >&2
[ -z "${RELEASE_SHELL_ID:-}" ] || [ "$shell_id" = "$RELEASE_SHELL_ID" ] ||
  die "build shell image $image is $shell_id, not RELEASE_SHELL_ID $RELEASE_SHELL_ID"

# The user: on Linux the caller's ids, with the group of the Docker socket,
# so files in the checkout and DIST stay the caller's. Docker Desktop maps
# file ownership on its shares itself, and its socket is root's in a
# container, so there the shell runs as root.
user=()
if [ "$(uname -s)" = Linux ]; then
  sock_gid="$(stat -c %g /var/run/docker.sock)" || die "no /var/run/docker.sock"
  user=(--user "$(id -u):$(id -g)" --group-add "$sock_gid")
fi
env_args=()
for v in CHAIN IMAGE_VARIANT DVT RELEASE_BUILDER_IMAGE RELEASE_BUILDER_ID SOURCE_DATE_EPOCH; do
  [ -z "${!v+x}" ] || env_args+=(-e "$v")
done
tty=()
[ ! -t 1 ] || tty=(-t)
# --init: PID 1 is an init that passes a signal on. Without it PID 1 is
# the lane's bash, which ignores SIGINT there. TINI_KILL_PROCESS_GROUP:
# the signal goes to the whole process group, so the step that runs ends
# too and not only the bash that waits for it.
docker run --rm ${tty[@]+"${tty[@]}"} --platform linux/amd64 --privileged \
  --init -e TINI_KILL_PROCESS_GROUP=1 \
  ${user[@]+"${user[@]}"} \
  -v /var/run/docker.sock:/var/run/docker.sock \
  "${mounts[@]}" -v "$DIST:$DIST" -v "$TMP:$TMP" -w "$ROOT" \
  -e HOME="$TMP/home" -e TMPDIR="$TMP" -e AZURE_CONFIG_DIR="$TMP/azure" \
  -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0="$ROOT" \
  -e DOCKER_DEFAULT_PLATFORM=linux/amd64 \
  -e RELEASE_BUILD_SHELL_ID="$shell_id" \
  ${env_args[@]+"${env_args[@]}"} \
  "$shell_id" bash -c 'mkdir -p "$HOME" "$AZURE_CONFIG_DIR" && exec bash release/release-build.sh "$1"' _ "$DIST"
