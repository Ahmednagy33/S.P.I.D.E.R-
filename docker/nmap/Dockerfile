FROM alpine:3.20
RUN apk add --no-cache nmap nmap-scripts && adduser -D -u 10001 scan
USER scan
ENTRYPOINT ["nmap"]
