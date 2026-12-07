FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    qemu-user-static python3 iproute2 tcpdump binutils procps gdb-multiarch \
    && rm -rf /var/lib/apt/lists/*
