# syntax=docker/dockerfile:1.7
# Lists every package inside an image with Syft; scripts/sbom.sh uses it. The scan has no network and never starts the image.
ARG IMAGE=scratch
FROM ${IMAGE} AS image

FROM anchore/syft:latest AS scan
ARG NAME ID
ENV SYFT_CHECK_FOR_APP_UPDATE=false SYFT_FILE_METADATA_SELECTION=none SYFT_SOURCE_NAME=${NAME} SYFT_SOURCE_VERSION=${ID}
RUN --network=none --mount=from=image,target=/image ["/syft", "scan", "dir:/image", "--base-path", "/image", "-q", "-o", "cyclonedx-json=/sbom.cdx.json"]

FROM scratch
COPY --from=scan /sbom.cdx.json /
