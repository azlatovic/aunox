# aunox-anomaly: the log anomaly detector of Aurum NOX.
#   docker build -t aunox-anomaly:0.6.1 detector
FROM python:3.12-slim
LABEL org.opencontainers.image.title="Aurum NOX anomaly detector" \
      org.opencontainers.image.licenses="MIT"
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN pip install --no-cache-dir drain3==0.9.11 \
 && useradd -r -u 10001 detector && mkdir /data && chown detector /data
WORKDIR /app
COPY detector.py .
USER detector
VOLUME /data
EXPOSE 12210/tcp 12210/udp
CMD ["python", "detector.py"]
