# syntax=docker/dockerfile:1
# ruoyi（若依）后端镜像：单二进制 ruoyi serve（Rust + PostgreSQL）
# 前端控制台独立部署在 Cloudflare Workers（见 frontend/），通过 Cloudflare Tunnel 指向本服务。

FROM rust:1.100.1-bookworm AS builder
WORKDIR /src
RUN apt-get update && apt-get install -y --no-install-recommends pkg-config libssl-dev \
    && rm -rf /var/lib/apt/lists/*
COPY . .
RUN cargo build --release -p ruoyi-cli --locked

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates libssl3 curl bash openssl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -m -u 10001 ruoyi \
    && mkdir -p /data && chown -R ruoyi:ruoyi /data
COPY --from=builder /src/target/release/ruoyi /usr/local/bin/ruoyi
USER ruoyi
ENV RUOYI_ADDR=0.0.0.0:8080 \
    RUOYI_DATA_DIR=/data \
    RUST_LOG=info
EXPOSE 8080
VOLUME ["/data"]
ENTRYPOINT ["ruoyi"]
CMD ["serve"]
