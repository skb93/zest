### zest built from source
## The repository is private, so the source is a local copy: hive/clients/zest/<local_path>
## (e.g. `git -C /path/to/zest archive HEAD --prefix=zest-src/ | tar -x -C hive/clients/zest`).
## The binary is built for the build host's CPU (no AVX-512, see build.zig) — run it there.
ARG baseimage=ubuntu
ARG tag=26.04

FROM $baseimage:$tag AS builder
ARG zig_version=0.17.1
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates xz-utils git \
    && apt-get clean && rm -rf /var/lib/apt/lists/*
RUN curl -fsSL https://ziglang.org/download/${zig_version}/zig-x86_64-linux-${zig_version}.tar.xz \
    | tar -xJ -C /opt && ln -s /opt/zig-x86_64-linux-${zig_version}/zig /usr/local/bin/zig
ARG local_path=zest-src
COPY $local_path /src
RUN cd /src && zig build node -Doptimize=ReleaseFast && cp zig-out/bin/zest /usr/local/bin/zest

FROM $baseimage:$tag
RUN apt-get update && apt-get install -y --no-install-recommends bash curl jq ca-certificates \
    && apt-get clean && rm -rf /var/lib/apt/lists/*
COPY --from=builder /usr/local/bin/zest /usr/local/bin/zest
COPY genesis.json /genesis.json
COPY mapper.jq /mapper.jq
COPY zest.sh /zest.sh
COPY enode.sh /hive-bin/enode.sh
RUN chmod +x /zest.sh /hive-bin/enode.sh

RUN /usr/local/bin/zest version 2>&1 | sed -E 's/^zest ([^ ]+) \(commit ([0-9a-f]+).*/\1+\2/' > /version.txt && cat /version.txt

EXPOSE 8545 8551 30303 30303/udp

ENTRYPOINT ["/zest.sh"]
