# The image of signin, the tool of test sign-ins (decision 0059). .github/workflows/image.yaml builds the executable in its job
# with no token, beside session's, and publishes it on a release tag: the build context holds linux/<arch>/signin for each
# platform, and this file has no RUN.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
ARG TARGETPLATFORM
LABEL org.opencontainers.image.title="session-signin" \
      org.opencontainers.image.description="signin: signs test identities in to a site behind session and checks the site" \
      org.opencontainers.image.source="https://github.com/truvity/session" \
      org.opencontainers.image.licenses="MIT"
COPY --chmod=0555 ${TARGETPLATFORM}/signin /usr/bin/signin
USER 65532:65532
ENTRYPOINT ["/usr/bin/signin"]
