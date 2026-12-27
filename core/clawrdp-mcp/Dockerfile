# Builds clawrdp-mcp in a Linux container for MCP registries (such as Glama) that start servers
# to introspect them. In a container it answers initialize and tools/list; tool calls need
# ClawRDP running on a Mac with the Agent API on (see docs/agent-api.md).
#
# Build from the repository root: docker build -f core/clawrdp-mcp/Dockerfile .
FROM rust:1-slim AS build
WORKDIR /src
COPY core ./core
RUN cd core && cargo build --release --locked -p clawrdp-mcp

FROM debian:stable-slim
COPY --from=build /src/core/target/release/clawrdp-mcp /usr/local/bin/clawrdp-mcp
ENTRYPOINT ["clawrdp-mcp"]
