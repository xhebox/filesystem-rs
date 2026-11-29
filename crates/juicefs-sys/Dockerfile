# The JuiceFS c-archive boxfs-juicefs links, for Linux and Android. Build it
# with this directory as the context:
#
#   docker build --target artifact --output type=local,dest=DIR crates/juicefs-sys
#
# writes libjuicefs-linux-<arch>.a into DIR (or
# libjuicefs-android-aarch64.a with `--build-arg TARGET_OS=android`).
# These are the {os}-{arch} names used by boxfs-juicefs-sys releases.

ARG TARGET_OS=linux

# The Linux build stage is Alpine, whose `cc` is musl's: the archive is linked
# into a musl-static binary, and cgo's C half (SQLite included) has to be the
# same libc as the rest of the process.
FROM golang:1.25-alpine AS build-linux
RUN apk add --no-cache build-base binutils patch

WORKDIR /src
COPY binding .
RUN --mount=type=cache,target=/go/pkg/mod \
	--mount=type=cache,target=/root/.cache/go-build \
	set -eu \
	&& go mod vendor \
	&& for p in patches/*.patch; do patch -p1 -d vendor/github.com/juicedata/juicefs < "$p"; done \
	&& mkdir -p /out \
	&& CGO_ENABLED=1 go build -mod=vendor -buildmode=c-archive -trimpath \
		-ldflags="-w -X=runtime.godebugDefault=asyncpreemptoff=1" \
		-tags=netgo,osusergo,nogspt -o /out/libjuicefs.a . \
	&& objcopy --remove-section=.init_array \
		--redefine-sym "_rt0_$(go env GOARCH)_linux_lib=juicefs_rt0" \
		--globalize-symbol=juicefs_rt0 \
		/out/libjuicefs.a \
	&& ld -r -dc --whole-archive /out/libjuicefs.a -o /out/juicefs.o \
	&& objcopy --strip-debug --wildcard --keep-global-symbol='juicefs_*' \
		/out/juicefs.o \
	&& ar rcs "/out/libjuicefs-linux-$(uname -m).a" /out/juicefs.o

# Go's platform table rejects `-buildmode=c-archive` for `GOOS=android`, so the
# archive is built as `GOOS=linux GOARCH=arm64` with the Android NDK's clang and
# LLVM binutils. An overlay switches `runtime/tls_arm64.s` onto its Android
# `TLS_SLOT_APP` branch (`DATA runtime.tls_g = 16`, `NOPTR`) so the archive
# carries no initial-exec `.tbss` relocations that Bionic's `dlopen` rejects.
FROM golang:1.25-bookworm AS build-android
# `unzip`, not `python3 -m zipfile`: the NDK's per-API compilers are symlinks
# to `clang`, and only unzip recreates them with their exec bits.
RUN apt-get update && apt-get install -y --no-install-recommends unzip patch \
	&& rm -rf /var/lib/apt/lists/* \
	&& wget -q https://dl.google.com/android/repository/android-ndk-r26d-linux.zip -O /tmp/ndk.zip \
	&& unzip -q /tmp/ndk.zip -d / \
	&& mv /android-ndk-r26d /android-ndk \
	&& rm /tmp/ndk.zip
ENV PATH="/android-ndk/toolchains/llvm/prebuilt/linux-x86_64/bin:${PATH}"

WORKDIR /src
COPY binding .
RUN --mount=type=cache,target=/go/pkg/mod \
	--mount=type=cache,target=/root/.cache/go-build \
	set -eu \
	&& GOOS=linux GOARCH=arm64 CGO_ENABLED=1 go mod vendor \
	&& for p in patches/*.patch; do patch -p1 -d vendor/github.com/juicedata/juicefs < "$p"; done \
	&& ln -sf /android-ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-ar /usr/local/bin/ar \
	&& sed -e 's/#ifdef TLSG_IS_VARIABLE/#ifdef GOOS_linux/' \
		-e 's/#ifdef GOOS_android/#ifdef GOOS_linux/' \
		/usr/local/go/src/runtime/tls_arm64.s > /tmp/tls_arm64.s \
	&& printf '{"Replace":{"/usr/local/go/src/runtime/tls_arm64.s":"/tmp/tls_arm64.s"}}\n' > /tmp/overlay.json \
	&& mkdir -p /out \
	&& CGO_ENABLED=1 GOOS=linux GOARCH=arm64 \
		CC=/android-ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android34-clang \
		AR=llvm-ar \
		go build -mod=vendor -overlay=/tmp/overlay.json -buildmode=c-archive -trimpath \
		-ldflags="-s -w -X=runtime.godebugDefault=asyncpreemptoff=1" \
		-tags=netgo,osusergo,nogspt -o /out/libjuicefs.a . \
	&& ld.lld -r --whole-archive /out/libjuicefs.a -o /out/juicefs.o \
	&& llvm-objcopy --remove-section=.init_array --strip-debug \
		--redefine-sym "_rt0_arm64_linux_lib=juicefs_rt0" \
		--wildcard --keep-global-symbol='juicefs_*' \
		/out/juicefs.o \
	&& llvm-ar rcs /out/libjuicefs-android-aarch64.a /out/juicefs.o

FROM build-${TARGET_OS} AS selected

# The last stage is what --output exports, so it holds only the archive.
FROM scratch AS artifact
COPY --from=selected /out/libjuicefs-*.a /
