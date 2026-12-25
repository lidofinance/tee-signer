# The release build shell: the host programs of release/release-build.sh
# in one pinned linux/amd64 image, so a lane can run on a host that is not
# x86_64 Linux (macOS with Docker Desktop) or lacks them.
# release/release-build-docker.sh builds it and runs the lane in it, with
# the host's Docker socket: the lane's own containers (the release
# builder, BuildKit, nitro-cli, the NTS toolchain) still run on the host's
# Docker, so the bytes they make do not depend on this image.
#
# Pinned like release/builder.Dockerfile: the base image by digest, the
# Debian packages by a snapshot.debian.org date, every download by
# sha256. The Python packages of the confcom wheel are those of
# build-shell-requirements.txt, each with its version and sha256. On a
# host, deploy.sh confcom-install lets pip pick their versions.
FROM debian:bookworm-slim@sha256:7c7b2c966bc9ee8cedfeef67e0e279108992c77681fa595db4a9d65c06ccc587

ARG SNAPSHOT=20261101T000000Z
ARG GO_VERSION=1.26.10
ARG GO_SHA256=ccfe7ae822d2c2f41f4fe7c956199967a4dac22d0ee0d2b2bfdb440aab3b20c5
ARG DOCKER_VERSION=29.9.3
ARG DOCKER_SHA256=3fb5d1f13014c18cc54945bc177c58a9056a482dada031e17d12cf2e6922c973
ARG BUILDX_VERSION=0.38.1
ARG BUILDX_SHA256=e25d5cd675092bb5d1d03632fdc46cdf3fede7b514dc5f023a105e00d3ce5ad4
ARG AZ_DEB=azure-cli_2.91.0-1~bookworm_amd64.deb
ARG AZ_SHA256=bcc05016bc32af140709e6f6a1178c3b0abddb8091cd9285817ce11ebb6dcd30
ARG CONFCOM_VERSION=2.3.0
ARG CONFCOM_SHA256=1c9f409518c16686046ee893d7d375518ac7a0ccd80ca4bf34ac8ba3186eb75d

RUN rm -f /etc/apt/sources.list.d/debian.sources \
 && printf '%s\n' \
    "deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/${SNAPSHOT} bookworm main" \
    "deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/${SNAPSHOT} bookworm-updates main" \
    "deb [check-valid-until=no] http://snapshot.debian.org/archive/debian-security/${SNAPSHOT} bookworm-security main" \
    >/etc/apt/sources.list \
 && apt-get -o Acquire::Retries=5 -o APT::Update::Error-Mode=any update \
 && pkgs="bash coreutils git jq python3 gettext-base file build-essential binutils binutils-aarch64-linux-gnu util-linux iproute2 qemu-user-static ca-certificates libbz2-1.0 libffi8 libssl3 libuuid1 zlib1g" \
 && ok=0 && for i in $(seq 1 30); do \
      apt-get -o Acquire::Retries=3 -qq install -d -y --no-install-recommends $pkgs && { ok=1; break; }; \
      echo "apt download try $i failed, retrying"; sleep 5; \
    done && [ "$ok" = 1 ] \
 && apt-get install -y --no-install-recommends --no-download $pkgs \
 && rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/*.deb

# Any Go does: the lane only reads build info with it. The builder's Go.
ADD --checksum=sha256:${GO_SHA256} https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz /tmp/go.tgz
RUN tar -C /usr/local -xzf /tmp/go.tgz && rm /tmp/go.tgz

# The docker CLI and the buildx plugin; the daemon is the host's.
ADD --checksum=sha256:${DOCKER_SHA256} https://download.docker.com/linux/static/stable/x86_64/docker-${DOCKER_VERSION}.tgz /tmp/docker.tgz
ADD --checksum=sha256:${BUILDX_SHA256} https://github.com/docker/buildx/releases/download/v${BUILDX_VERSION}/buildx-v${BUILDX_VERSION}.linux-amd64 /usr/local/lib/docker/cli-plugins/docker-buildx
RUN tar -C /tmp -xzf /tmp/docker.tgz docker/docker && mv /tmp/docker/docker /usr/local/bin/docker \
 && rm -rf /tmp/docker /tmp/docker.tgz && chmod 0755 /usr/local/lib/docker/cli-plugins/docker-buildx

# az and the confcom extension of platform-azure/deploy/common.sh, in a
# folder any user can read: the lane runs as the caller's user id.
ADD --checksum=sha256:${AZ_SHA256} https://packages.microsoft.com/repos/azure-cli/pool/main/a/azure-cli/${AZ_DEB} /tmp/az.deb
ADD --checksum=sha256:${CONFCOM_SHA256} https://azcliprod.blob.core.windows.net/cli-extensions/confcom-${CONFCOM_VERSION}-py3-none-any.whl /tmp/confcom-${CONFCOM_VERSION}-py3-none-any.whl
ENV AZURE_EXTENSION_DIR=/opt/az-extensions \
    AZURE_CORE_COLLECT_TELEMETRY=false
# The Python packages the confcom wheel needs. pip downloads exactly the
# files of build-shell-requirements.txt and checks each sha256
# (--require-hashes, --no-deps: a package that is not in the list is not
# fetched).
COPY build-shell-requirements.txt /tmp/confcom-requirements.txt
RUN dpkg -i /tmp/az.deb && rm /tmp/az.deb \
 && /opt/az/bin/python3 -I -m pip download --disable-pip-version-check --no-cache-dir \
      --require-hashes --no-deps --only-binary=:all: \
      -r /tmp/confcom-requirements.txt -d /tmp/confcom-wheels
# az extension add runs pip, which finds the wheel's dependencies in that
# folder: the step has no network and pip has no index. A dependency that
# is not in the list fails the step. The last check: the extension holds
# the packages of the list at those versions and no other.
RUN --network=none \
    PIP_NO_INDEX=1 PIP_FIND_LINKS=/tmp/confcom-wheels AZURE_CONFIG_DIR=/tmp/az-install \
    az extension add --source /tmp/confcom-${CONFCOM_VERSION}-py3-none-any.whl --yes \
 && want="$(sed -n 's/^\([a-z0-9_.-]*==[^ ]*\) .*/\1/p' /tmp/confcom-requirements.txt | LC_ALL=C sort)" \
 && got="$(cd "$AZURE_EXTENSION_DIR/confcom" && ls -d *.dist-info | sed 's/\.dist-info$//; s/-\([^-]*\)$/==\1/' | tr 'A-Z' 'a-z' | grep -v '^confcom==' | LC_ALL=C sort)" \
 && { [ "$got" = "$want" ] || { echo "the confcom extension holds:"; echo "$got"; echo "build-shell-requirements.txt lists:"; echo "$want"; exit 1; }; } \
 && rm -rf /tmp/az-install /tmp/confcom-*.whl /tmp/confcom-wheels /tmp/confcom-requirements.txt \
 && chmod -R a+rX "$AZURE_EXTENSION_DIR" \
 && chmod a+x "$AZURE_EXTENSION_DIR"/confcom/azext_confcom/bin/dmverity-vhd \
 && test "$(az extension show -n confcom --query version -o tsv)" = "$CONFCOM_VERSION"

# RELEASE_BUILD_SHELL tells release-build.sh it runs in this image (its
# host check then reads this image's arch, not the host kernel's).
# DOCKER_DEFAULT_PLATFORM: the lane's Docker steps that name no platform
# build and run linux/amd64 images, also on the Docker of an arm64 host.
ENV PATH=/usr/local/go/bin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    GOTOOLCHAIN=local \
    RELEASE_BUILD_SHELL=1 \
    DOCKER_DEFAULT_PLATFORM=linux/amd64 \
    LC_ALL=C.UTF-8 \
    TZ=UTC
