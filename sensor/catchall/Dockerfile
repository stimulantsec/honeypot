FROM python:3.15-alpine
RUN apk add --no-cache openssl && adduser -D -u 10001 hp && mkdir /log && chown hp /log
COPY catchall.py /catchall.py
USER 10001
# Fresh self-signed cert per start, so sensors don't share a fingerprintable key.
CMD ["sh", "-c", "openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=localhost -days 3650 -keyout /tmp/key.pem -out /tmp/cert.pem 2>/dev/null && exec python3 -u /catchall.py"]
