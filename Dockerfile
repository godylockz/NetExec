FROM python:3.13-slim-bookworm@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3 AS builder
ENV LANG=C.UTF-8
ENV LC_ALL=C.UTF-8
ENV PIP_NO_CACHE_DIR=off
ENV UV_COMPILE_BYTECODE=1
ENV UV_LINK_MODE=copy

WORKDIR /usr/src/netexec

RUN apt update && \
    apt install -y --no-install-recommends \
        libffi-dev \
        libkrb5-dev \
        libxml2-dev \
        libxslt-dev \
        libssl-dev \
        openssl \
        autoconf \
        g++ \
        python3-dev \
        curl \
        git \
        unzip \
    && apt clean && rm -rf /var/lib/apt/lists/*

ARG RUST_TOOLCHAIN=1.100.1
RUN curl https://sh.rustup.rs -sSf | bash -s -- -y --default-toolchain "$RUST_TOOLCHAIN"
ENV PATH="/root/.cargo/bin:${PATH}"

COPY --from=ghcr.io/astral-sh/uv:0.13.9@sha256:d3b601f0c7b118bc1753febf7c41cc80981df678445e0254284eecf84db79a7d /uv /bin/uv
COPY . .
ARG NETEXEC_VERSION=0.0.0+docker
RUN POETRY_DYNAMIC_VERSIONING_BYPASS="$NETEXEC_VERSION" uv sync --frozen --no-dev --no-editable

FROM python:3.13-slim-bookworm@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3

ENV LANG=C.UTF-8
ENV LC_ALL=C.UTF-8
ENV PIP_NO_CACHE_DIR=off
ENV PATH="/usr/src/netexec/.venv/bin:${PATH}"

WORKDIR /usr/src/netexec

COPY --from=builder /usr/src/netexec/.venv /usr/src/netexec/.venv

RUN apt update && \
    apt install -y --no-install-recommends \
        libgssapi-krb5-2 \
        libkrb5-3 \
        openssl \
    && apt clean && rm -rf /var/lib/apt/lists/*

ENTRYPOINT ["nxc"]
