# Linux environment for the Valgrind constant-time check (spec Sec. 4.7;
# docs/specification.md). Valgrind does not run on macOS/arm64.
FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends gcc make libc6-dev libssl-dev valgrind \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /w
