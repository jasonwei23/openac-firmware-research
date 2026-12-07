FROM debian:bookworm-slim AS qemu-build
RUN printf '%s\n' \
    'deb-src [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] http://deb.debian.org/debian bookworm main' \
    'deb-src [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] http://deb.debian.org/debian-security bookworm-security main' \
    > /etc/apt/sources.list.d/qemu-source.list \
    && apt-get update && apt-get install -y --no-install-recommends \
    build-essential dpkg-dev pkg-config ninja-build python3 meson \
    libglib2.0-dev libpixman-1-dev zlib1g-dev libpcre2-dev \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY qemu/apply_alignment.py qemu/check_alignment.py /build/
ARG QEMU_SOURCE_VERSION=1:7.2+dfsg-7+deb12u18
# Download from signed Debian source indices. Keep source and build trees in
# one layer so the final builder snapshot does not retain large temporary copies.
RUN apt-get update && apt-get source "qemu=${QEMU_SOURCE_VERSION}" \
    && python3 /build/apply_alignment.py /build/qemu-7.2+dfsg \
    && mkdir /build/qemu-build && cd /build/qemu-build \
    && ../qemu-7.2+dfsg/configure --target-list=mips-linux-user --static \
       --disable-system --disable-docs --disable-tools --disable-guest-agent \
       --disable-plugins --disable-capstone --disable-slirp --disable-gio \
       --disable-werror --with-pkgversion=openac-unaligned-opt-in \
    && ninja -j4 qemu-mips && strip qemu-mips \
    && python3 /build/check_alignment.py --qemu /build/qemu-build/qemu-mips \
    && mkdir /out && cp qemu-mips /out/qemu-mips \
    && cd / && rm -rf /build /var/lib/apt/lists/*

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    qemu-user-static python3 iproute2 tcpdump binutils procps gdb-multiarch \
    && rm -rf /var/lib/apt/lists/*
COPY --from=qemu-build /out/qemu-mips /usr/bin/qemu-mips-static
