# Disposable analysis container for the SMAHG local sandbox driver.
# Lean Debian with the tools the detonation monitor needs (strace + file).
FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        strace file procps python3 unzip bzip2 xz-utils \
    && rm -rf /var/lib/apt/lists/*

# Samples are copied into /work at run time (never baked into the image).
WORKDIR /work