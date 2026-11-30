# Link sandbox: downloads a suspicious URL inside a locked-down container and
# analyses it statically. Nothing downloaded is ever executed.
# The desktop app also starts session.sh, which streams Chromium over noVNC
# and exposes a localhost control API for the live safety report.
FROM python:3.12-slim-bookworm

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/tmp

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        clamav clamav-freshclam libmagic1 p7zip-full \
        chromium fonts-liberation fonts-noto-core fonts-noto-cjk fonts-noto-color-emoji \
        ca-certificates \
        xvfb x11vnc novnc websockify \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt /opt/sandbox/requirements.txt
RUN pip install --no-cache-dir -r /opt/sandbox/requirements.txt

# ClamAV signatures are baked into the image so scans need no write access.
# scan.ps1 -Update rebuilds with a new value here to refresh them.
ARG CLAMAV_REFRESH=initial
RUN echo "Fetching ClamAV signatures ($CLAMAV_REFRESH)" \
    && freshclam --stdout \
    && chmod -R a+rX /var/lib/clamav

RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin scanner \
    && mkdir -p /downloads /etc/chromium/policies/managed \
    && chown 10001:10001 /downloads

# Interactive browser mode (scan.ps1 -Browse and the desktop app).
COPY chromium-policy.json /etc/chromium/policies/managed/sandbox.json
COPY browse.sh session.sh /opt/sandbox/
RUN sed -i 's/\r$//' /opt/sandbox/browse.sh /opt/sandbox/session.sh \
    && chmod 755 /opt/sandbox/browse.sh /opt/sandbox/session.sh
EXPOSE 6080 9090

COPY scanner.py monitor.py /opt/sandbox/

USER 10001
WORKDIR /work
ENTRYPOINT ["python", "/opt/sandbox/scanner.py"]
