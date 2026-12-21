# The JuiceFS c-archive boxfs-juicefs links, for Linux, Android and macOS. Build it
# with this directory as the context:
#
#   docker build --target artifact --output type=local,dest=DIR crates/juicefs-sys
#
# writes libjuicefs-linux-<arch>.a into DIR. For arm64 cross builds, use
# --build-arg TARGET_OS=android or --build-arg TARGET_OS=macos.
# These are the {os}-{arch} names used by boxfs-juicefs-sys releases.

ARG TARGET_OS=linux
ARG JUICEFS_TAGS=netgo,osusergo,nogspt,nogs,noobs,notos,nobos,noqiniu,noks3,noibmcos,noqingstor,noufile,nob2,noswift,nostorj,nohdfs,nosftp,nonfs,nocifs,nodragonfly,notikv,noetcd,nobadger,noazure,nooss,nocos

# The Linux build stage is Alpine, whose `cc` is musl's: the archive is linked
# into a musl-static binary, and cgo's C half (SQLite included) has to be the
# same libc as the rest of the process.
FROM golang:1.25-alpine AS build-linux
ARG JUICEFS_TAGS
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
		-tags=${JUICEFS_TAGS} -o /out/libjuicefs.a . \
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
ARG JUICEFS_TAGS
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
		-tags=${JUICEFS_TAGS} -o /out/libjuicefs.a . \
	&& ld.lld -r --whole-archive /out/libjuicefs.a -o /out/juicefs.o \
	&& llvm-objcopy --remove-section=.init_array --strip-debug \
		--redefine-sym "_rt0_arm64_linux_lib=juicefs_rt0" \
		--wildcard --keep-global-symbol='juicefs_*' \
		/out/juicefs.o \
	&& llvm-ar rcs /out/libjuicefs-android-aarch64.a /out/juicefs.o

FROM ghcr.io/crazy-max/osxcross:15.5-r0-alpine AS osxcross
FROM golang:1.25.14-alpine3.24 AS build-macos
ARG JUICEFS_TAGS
RUN apk add --no-cache clang llvm lld musl-dev patch \
	&& ln -s /usr/bin/llvm-ar /usr/local/bin/ar
# osxcross's ld64 asserts on arm64 addends >= 4 MiB during -r. Have Go
# insert intermediate labels every 4 MiB instead of 8 MiB and use them sooner.
RUN --mount=type=cache,target=/root/.cache/go-build \
	sed -i -e 's/machoRelocLimit = 1 << 23/machoRelocLimit = 1 << 22/' \
		-e 's/xadd != signext24(xadd)/(xadd >= machoRelocLimit || &)/' \
		/usr/local/go/src/cmd/link/internal/arm64/asm.go \
	&& go install cmd/link
ENV PATH="/osxcross/bin:${PATH}" LD_LIBRARY_PATH=/osxcross/lib \
	MACOSX_DEPLOYMENT_TARGET=11.0 GOOS=darwin GOARCH=arm64 CGO_ENABLED=1 \
	CC=oa64-clang

WORKDIR /src
COPY binding .
RUN --mount=type=bind,from=osxcross,source=/osxcross,target=/osxcross \
	--mount=type=cache,target=/go/pkg/mod \
	--mount=type=cache,target=/root/.cache/go-build \
	set -eu \
	&& go mod vendor \
	&& for p in patches/*.patch; do patch -p1 -d vendor/github.com/juicedata/juicefs < "$p"; done \
	&& mkdir -p /out \
	&& go build -mod=vendor -buildmode=c-archive -trimpath \
		-ldflags="-s -w -X=runtime.godebugDefault=asyncpreemptoff=1" \
		-tags=${JUICEFS_TAGS} -o /out/libjuicefs.a . \
	&& llvm-objcopy --remove-section=__DATA,__mod_init_func \
		--globalize-symbol=__rt0_arm64_darwin_lib \
		--globalize-symbol=_juicefs_rt0 \
		--redefine-sym __rt0_arm64_darwin_lib=_juicefs_rt0 \
		/out/libjuicefs.a \
	&& oa64-clang -r -nostdlib -Wl,-all_load /out/libjuicefs.a -o /out/juicefs.o \
	&& llvm-objcopy --strip-debug --wildcard --keep-global-symbol='_juicefs_*' \
		/out/juicefs.o \
	&& llvm-ar rcs /out/libjuicefs-macos-aarch64.a /out/juicefs.o

FROM build-${TARGET_OS} AS selected

# The last stage is what --output exports, so it holds only the archive.
FROM scratch AS artifact
COPY --from=selected /out/libjuicefs-*.a /
