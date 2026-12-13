FROM golang:1.22-alpine AS build
WORKDIR /src
COPY backend/ .
RUN CGO_ENABLED=0 go build -o /greenflow .
FROM alpine:3.20
COPY --from=build /greenflow /greenflow
COPY frontend /frontend
ENV STATIC_DIR=/frontend
CMD ["/greenflow"]
