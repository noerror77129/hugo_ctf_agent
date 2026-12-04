FROM python:3.12-slim

ENV DEBIAN_FRONTEND=noninteractive
ENV PYTHONUNBUFFERED=1
ARG DEBIAN_MIRROR_URL=http://deb.debian.org/debian

RUN sed -i "s|http://deb.debian.org/debian|${DEBIAN_MIRROR_URL}|g" /etc/apt/sources.list.d/debian.sources 2>/dev/null || true \
    && apt-get update && apt-get install -y --no-install-recommends \
        bash ca-certificates curl wget jq git \
        iproute2 procps util-linux coreutils bind9-dnsutils \
        netcat-openbsd socat openssl proxychains4 nmap \
        file binutils gcc g++ gdb strace ltrace patchelf binwalk \
        sqlite3 nodejs php-cli sqlmap tshark \
        libnss3 libnspr4 libatk1.0-0t64 libatk-bridge2.0-0t64 libcups2t64 \
        libdrm2 libxkbcommon0 libxcomposite1 libxdamage1 libxfixes3 libxrandr2 \
        libgbm1 libasound2t64 libpango-1.0-0 libcairo2 libx11-6 libxcb1 \
        libxext6 libxrender1 libxtst6 libxi6 libxss1 libx11-xcb1 libexpat1 \
        libdbus-1-3 libglib2.0-0 libfontconfig1 fonts-liberation fonts-unifont \
        unzip tar gzip xz-utils bzip2 xxd less \
    && rm -rf /var/lib/apt/lists/*

# radare2 is not packaged in Debian trixie; install the pinned upstream .deb.
# Set INSTALL_RADARE2=0 to skip the GitHub download when the build host has
# restricted GitHub access (the rest of the image remains usable).
ARG INSTALL_RADARE2=1
RUN if [ "$INSTALL_RADARE2" = "1" ]; then \
        curl -fsSL -o /tmp/radare2.deb \
            https://github.com/radareorg/radare2/releases/download/6.2.6/radare2_6.2.6_amd64.deb \
        && apt-get install -y --no-install-recommends /tmp/radare2.deb \
        && rm -f /tmp/radare2.deb \
        && r2 -v; \
    else \
        echo "skipping radare2 (INSTALL_RADARE2=0)"; \
    fi

WORKDIR /app
ARG PIP_INDEX_URL=https://pypi.org/simple
ARG PLAYWRIGHT_DOWNLOAD_HOST=https://cdn.playwright.dev

COPY deploy/hosted/requirements.txt /app/deploy/hosted/requirements.txt
RUN python3 -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir --index-url ${PIP_INDEX_URL} --upgrade pip \
    && /opt/venv/bin/pip install --no-cache-dir --index-url ${PIP_INDEX_URL} -r /app/deploy/hosted/requirements.txt \
    && PLAYWRIGHT_DOWNLOAD_HOST=${PLAYWRIGHT_DOWNLOAD_HOST} /opt/venv/bin/playwright install chromium --no-shell

# ffuf is not packaged in Debian trixie; install a pinned upstream binary.
# Set INSTALL_FFUF=0 to skip the GitHub download on restricted build hosts.
ARG INSTALL_FFUF=1
RUN if [ "$INSTALL_FFUF" = "1" ]; then \
        curl -fsSL -o /tmp/ffuf.tar.gz \
            https://github.com/ffuf/ffuf/releases/download/v2.1.0/ffuf_2.1.0_linux_amd64.tar.gz \
        && tar -xzf /tmp/ffuf.tar.gz -C /usr/local/bin ffuf \
        && chmod +x /usr/local/bin/ffuf \
        && rm -f /tmp/ffuf.tar.gz \
        && ffuf -V; \
    else \
        echo "skipping ffuf (INSTALL_FFUF=0)"; \
    fi

COPY ctf_agent /app/ctf_agent
COPY kb /app/kb
COPY config/agent.hosted.json config/schedule.hosted.json config/platform.tsec.json config/scope.hosted.json \
     config/agent.v4.json config/schedule.v4.json config/models.tiered.json /app/config/
COPY deploy/hosted /app/deploy/hosted
# strict_contracts validates that each tool's contract_test_ref exists.
COPY tests/contracts/test_exec_proxy.py tests/contracts/test_ssh_tool.py \
     tests/contracts/test_tool_contracts.py tests/contracts/test_web_search.py \
     tests/contracts/test_capability_tools.py tests/contracts/test_v3_single_agent_architecture.py \
     tests/contracts/test_v4_tools.py tests/contracts/test_workbench.py /app/tests/contracts/

RUN mkdir -p /app/runs \
    && chmod -R a+rwX /app/config /app/runs \
    && chmod +x /app/deploy/hosted/entrypoint.sh

ENV PATH=/opt/venv/bin:$PATH
ENTRYPOINT ["/app/deploy/hosted/entrypoint.sh"]
