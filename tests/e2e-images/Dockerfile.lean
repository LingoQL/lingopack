FROM lingopack/e2e-toolbox:latest
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends zstd && rm -rf /var/lib/apt/lists/*
RUN curl -fsSL -o /tmp/lean.tar.zst https://github.com/leanprover/lean4/releases/download/v4.37.1/lean-4.37.1-linux_aarch64.tar.zst && mkdir -p /opt/lean && tar --zstd -xf /tmp/lean.tar.zst -C /opt/lean --strip-components=1 && rm /tmp/lean.tar.zst
ENV PATH="/opt/lean/bin:${PATH}"
RUN lean --version && lake --version
