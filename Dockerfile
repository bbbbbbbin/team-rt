FROM mcr.microsoft.com/playwright/python:v1.49.0-noble

ARG USE_CN_MIRROR=false

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DEBIAN_FRONTEND=noninteractive \
    DISPLAY=:99 \
    DATA_DIR=/app/data \
    PORT=18765 \
    NOVNC_PORT=18766 \
    RUNNING_IN_DOCKER=true \
    DOCKER_REWRITE_LOCALHOST=true \
    PLAYWRIGHT_HEADLESS=false

WORKDIR /app

# Optionally switch Ubuntu mirror when building in mainland China; overseas VPS uses official fast mirrors
RUN if [ "$USE_CN_MIRROR" = "true" ]; then \
        sed -i 's|http://archive.ubuntu.com/ubuntu|https://mirrors.tuna.tsinghua.edu.cn/ubuntu|g; s|http://security.ubuntu.com/ubuntu|https://mirrors.tuna.tsinghua.edu.cn/ubuntu|g' /etc/apt/sources.list.d/ubuntu.sources 2>/dev/null || true; \
    fi \
    && apt-get -o Acquire::Retries=5 update \
    && apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
        curl \
        ca-certificates \
        xvfb \
        fluxbox \
        x11vnc \
        novnc \
        websockify \
        supervisor \
        fonts-wqy-zenhei \
    && if [ "$(dpkg --print-architecture)" = "amd64" ]; then \
        curl -fsSL https://dl.google.com/linux/direct/google-chrome-stable_current_amd64.deb -o /tmp/google-chrome.deb \
        && apt-get -o Acquire::Retries=5 install -y --no-install-recommends /tmp/google-chrome.deb \
        && rm -f /tmp/google-chrome.deb; \
    fi \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt ./
# Keep playwright pinned to 1.49.0 to reuse the pre-installed Chromium in the base image
RUN sed 's/^playwright>=.*/playwright==1.49.0/' requirements.txt > /tmp/requirements-docker.txt \
    && if [ "$USE_CN_MIRROR" = "true" ]; then \
        pip install --no-cache-dir --ignore-installed -i https://pypi.tuna.tsinghua.edu.cn/simple -r /tmp/requirements-docker.txt; \
    else \
        pip install --no-cache-dir --ignore-installed -r /tmp/requirements-docker.txt; \
    fi \
    && rm -f /tmp/requirements-docker.txt

COPY backend ./backend
COPY frontend ./frontend
COPY docker ./docker

RUN sed -i 's/\r$//' /app/docker/entrypoint.sh /app/docker/supervisord.conf \
    && chmod +x /app/docker/entrypoint.sh \
    && mkdir -p /app/data

EXPOSE 18765 18766

ENTRYPOINT ["/app/docker/entrypoint.sh"]
