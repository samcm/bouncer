# syntax=docker/dockerfile:1

FROM debian:13-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates tini \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 65532 --home-dir /var/lib/bouncer --create-home --shell /usr/sbin/nologin bouncer \
    && mkdir -p /etc/bouncer /var/lib/bouncer \
    && chown bouncer:bouncer /var/lib/bouncer

ARG TARGETARCH
COPY --chmod=0755 $TARGETARCH/bouncer /usr/local/bin/bouncer

LABEL org.opencontainers.image.source=https://github.com/samcm/bouncer
USER bouncer
VOLUME /var/lib/bouncer
ENTRYPOINT ["/usr/bin/tini", "--", "bouncer"]
CMD ["--help"]
