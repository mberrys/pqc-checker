FROM golang:1.24-alpine AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /pqc-checker .

FROM gcr.io/distroless/static-debian12
COPY --from=build /pqc-checker /pqc-checker
ENV ADDR=:8080 LEADS_FILE=/data/leads.jsonl TRUST_PROXY=1
EXPOSE 8080
ENTRYPOINT ["/pqc-checker"]
