# Net Labs Home's image: the self-contained builds from build.ps1 (dist/linux-amd64, dist/linux-arm64) on Microsoft's
# chiseled runtime-deps base: no shell, no package manager, a non-root user (app, 1654). The -extra variant has the
# time zones, so TZ sets the dashboard's hours. Built for both architectures from the context home/:
#
#   docker buildx build --platform linux/amd64,linux/arm64 -f packaging/Dockerfile -t <registry>/netlabs-home:<v> .
#
# Nothing is compiled here, so no emulation is needed for arm64.
# The chiseled base has no shell to make /data with: it is made here, owned by the image's user, so a named volume
# starts writable for it.
# on the build machine's own platform: a folder is the same for every architecture, so no emulation
FROM --platform=$BUILDPLATFORM busybox:stable AS prep
RUN mkdir /data

FROM mcr.microsoft.com/dotnet/runtime-deps:10.0-noble-chiseled-extra
ARG TARGETARCH
COPY --from=prep --chown=1654:1654 /data /data
COPY --chmod=755 dist/linux-${TARGETARCH}/netlabs-home /app/netlabs-home
ENV STATE_DIRECTORY=/data
# the container has its own addresses: every one of them, and they change with each start
ENV NETLABS_HOME_BIND=any
# the base image's 8080 isn't used (the interface's port is the settings'): cleared, so the log doesn't warn of it
ENV ASPNETCORE_HTTP_PORTS=
VOLUME /data
EXPOSE 53/udp 53/tcp 3000/tcp 80/tcp 443/tcp
USER app
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s CMD ["/app/netlabs-home", "--health"]
ENTRYPOINT ["/app/netlabs-home"]
