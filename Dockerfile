# Aurum NOX (aunox): one image, Vector built in.
#   docker build -t aunox:0.20.0 .
ARG VECTOR_VERSION=0.53.0

FROM timberio/vector:${VECTOR_VERSION}-debian AS vector
# find the binary wherever the image keeps it
RUN cp "$(command -v vector || ls /usr/bin/vector /usr/local/bin/vector 2>/dev/null | head -n1)" /tmp/vector

FROM python:3.12-slim
LABEL org.opencontainers.image.title="Aurum NOX" \
      org.opencontainers.image.description="Live network and attack view built from Graylog (NetFlow, logins, DHCP)" \
      org.opencontainers.image.licenses="MIT"

# Vector is used unchanged (MPL-2.0, see licenses/)
COPY --from=vector /tmp/vector /usr/local/bin/vector

WORKDIR /opt/aunox
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && rm requirements.txt
COPY app ./app
COPY ui ./ui
COPY graylog ./graylog
COPY vector ./vector
COPY LICENSE THIRD_PARTY_LICENSES.md ./
COPY licenses ./licenses

# deploy/install.sh gives this number the folder for update requests
RUN useradd --system --uid 10001 --home /data aunox && mkdir -p /data && chown aunox /data
USER aunox
ENV AUNOX_DATA=/data PYTHONUNBUFFERED=1
VOLUME ["/data"]
EXPOSE 8090/tcp 12201/udp 12202/udp
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8090/api/ping', timeout=4)" || exit 1
ENTRYPOINT ["python", "-m", "app"]
CMD ["serve"]
