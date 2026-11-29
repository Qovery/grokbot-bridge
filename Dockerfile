# Tests run in the build: if any fails, the image is not built and Qovery
# does not deploy. Results are posted to GitHub as commit statuses when the
# GITHUB_STATUS_TOKEN and GIT_COMMIT_SHA build arguments are set.
FROM golang:1.25-bookworm AS go

FROM postgres:18-bookworm AS test
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev ca-certificates curl \
	&& rm -rf /var/lib/apt/lists/*
COPY --from=go /usr/local/go /usr/local/go
ENV PATH=/usr/local/go/bin:$PATH GOPATH=/tmp/go GOCACHE=/tmp/go-cache CGO_ENABLED=1
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN chown -R postgres:postgres /src /tmp/go
USER postgres
ARG GIT_COMMIT_SHA=""
ARG GITHUB_STATUS_TOKEN=""
ARG STATUS_TARGET_URL=""
RUN bash scripts/ci.sh && touch /tmp/tests-passed

FROM golang:1.25-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=test /tmp/tests-passed /tmp/tests-passed
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /grokbot-bridge .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /grokbot-bridge /grokbot-bridge
USER nonroot
EXPOSE 8080
ENTRYPOINT ["/grokbot-bridge"]
