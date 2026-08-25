# budibase-railway

Deployment shims for running [Budibase](https://github.com/Budibase/budibase) on
[Railway](https://railway.com). Everything else in the stack runs upstream's
published images unmodified.

## `proxy/`

`FROM budibase/proxy:v3.43.0` plus two patches to the image's own nginx template:

| Patch | Why |
|---|---|
| `resolver … ipv4=off` (was `ipv6=off`) | Railway's private network routes only over IPv6; a service's `10.x` A record is unroutable from a peer, so upstream's Compose-oriented setting resolves every upstream to a dead address. |
| Reject `X-Amz-Content-Sha256: STREAMING-UNSIGNED-PAYLOAD-TRAILER`, and allow only `GET`/`HEAD` through to MinIO | CVE-2026-41145 / GHSA-hv4r-mvr4-25vw lets a caller write arbitrary objects to MinIO with only an access key. The proxy publishes MinIO to the internet, and Budibase embeds the access key in every presigned URL, so the key is not secret. No patched open-source MinIO release exists; this is the advisory's own edge workaround. |

`docker-entrypoint.d/15-railway-resolver.envsh` reads the private DNS server out
of `/etc/resolv.conf` at boot and brackets it for nginx, so the resolver address
is never pinned in a service variable.

Each patch asserts its own result in the same `RUN` layer — an upstream rewrite
fails the build instead of crash-looping a container.

No secrets live in this repo.
