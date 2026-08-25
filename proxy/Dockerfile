# Budibase's own edge proxy, adapted for Railway.
#
# Two changes, both applied to the image's nginx template so they survive
# envsubst, and both asserted so an upstream rewrite fails the build loudly
# instead of crash-looping a container:
#
#   1. Railway's private network routes only over IPv6 — a service's 10.x A
#      record is unroutable from a peer. Upstream pins the resolver to
#      "ipv6=off" for Docker Compose, which here resolves every upstream to an
#      address nothing can reach. nginx >= 1.23.1 has "ipv4=off", the inverse.
#
#   2. CVE-2026-41145 / GHSA-hv4r-mvr4-25vw: every open-source MinIO release
#      lets a caller write arbitrary objects with only an access key by sending
#      credentials in the query string with an unsigned trailer. The proxy
#      publishes MinIO to the internet (the "/" catch-all and "/files/signed/"),
#      and Budibase puts the access key into every presigned URL it hands a
#      browser, so the key is not a secret. There is no patched OSS release.
#      Apply the advisory's own workaround at the edge — reject the
#      unsigned-trailer header — and additionally allow only GET/HEAD through to
#      MinIO, since Budibase uploads go to the app API over the private network
#      and never traverse this proxy.
FROM budibase/proxy:v3.43.0

ARG TEMPLATE=/etc/nginx/templates/nginx.conf.template

# 0. Railway hosts report 48 cores while the service quota is ~8, so
#    "worker_processes auto" spawns 48 nginx workers against a cgroup that can
#    schedule a fraction of them.
RUN sed -i 's/^worker_processes        auto;/worker_processes        2;/' "$TEMPLATE" \
    && grep -q '^worker_processes        2;' "$TEMPLATE"

# 1. IPv6-only private network
RUN sed -i 's/valid=10s ipv6=off;/valid=10s ipv4=off;/' "$TEMPLATE" \
    && grep -q 'valid=10s ipv4=off;' "$TEMPLATE" \
    && ! grep -q 'ipv6=off' "$TEMPLATE"

# 2a. Reject unsigned-trailer uploads anywhere on the public listener
RUN sed -i 's|^    server_name  _;|    server_name  _;\n\n    # CVE-2026-41145 (MinIO): unsigned-trailer requests can bypass signature\n    # verification. No Budibase flow sends this header through the proxy.\n    if ($http_x_amz_content_sha256 = "STREAMING-UNSIGNED-PAYLOAD-TRAILER") {\n      return 403;\n    }|' "$TEMPLATE" \
    && grep -q 'STREAMING-UNSIGNED-PAYLOAD-TRAILER' "$TEMPLATE"

# 2b. MinIO is read-only from the public edge
RUN sed -i 's|^      proxy_pass      \$minio;|      limit_except GET HEAD { deny all; }\n\n      proxy_pass      $minio;|' "$TEMPLATE" \
    && [ "$(grep -c 'limit_except GET HEAD' "$TEMPLATE")" = "2" ]

COPY docker-entrypoint.d/15-railway-resolver.envsh /docker-entrypoint.d/15-railway-resolver.envsh
RUN chmod 0755 /docker-entrypoint.d/15-railway-resolver.envsh \
    && sh -n /docker-entrypoint.d/15-railway-resolver.envsh

EXPOSE 10000
