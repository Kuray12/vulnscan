# VulnScan Tools — all-in-one security tooling container
FROM python:3.12-slim

# Install system deps + security tools
RUN apt-get update && apt-get install -y --no-install-recommends \
    # Recon
    nmap \
    dnsutils \
    whois \
    # Web/vuln
    curl \
    wget \
    jq \
    # Network
    iputils-ping \
    iproute2 \
    net-tools \
    # Credentials
    hydra \
    # Utils
    git \
    unzip \
    && rm -rf /var/lib/apt/lists/*

# Install Python security tools
RUN pip install --no-cache-dir \
    httpx \
    shodan \
    censys

# Install Go-based tools (subfinder, httpx, nuclei, katana, ffuf, dalfox)
ENV GO_BIN=/usr/local/go/bin
ENV PATH="${GO_BIN}:${PATH}"

RUN apt-get update && apt-get install -y --no-install-recommends \
    golang-go \
    && rm -rf /var/lib/apt/lists/*

# subfinder
RUN go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest 2>/dev/null || true
# httpx
RUN go install github.com/projectdiscovery/httpx/cmd/httpx@latest 2>/dev/null || true
# nuclei
RUN go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest 2>/dev/null || true
# katana
RUN go install github.com/projectdiscovery/katana/cmd/katana@latest 2>/dev/null || true
# ffuf
RUN go install github.com/ffuf/ffuf/v2@latest 2>/dev/null || true
# dalfox
RUN go install github.com/hahwul/dalfox/v2@latest 2>/dev/null || true

# wafw00f
RUN pip install --no-cache-dir wafw00f 2>/dev/null || true

# sqlmap
RUN git clone --depth 1 https://github.com/sqlmapproject/sqlmap.git /opt/sqlmap 2>/dev/null || true

# Wordlists (minimal)
RUN mkdir -p /usr/share/wordlists && \
    echo -e "admin\nlogin\napi\nwp-login.php\n.env\n.git\nrobots.txt\nsitemap.xml\n.bash_history\n.DS_Store" > /usr/share/wordlists/common.txt

# Set working directory
WORKDIR /scan

# Default command
ENTRYPOINT []
CMD ["bash"]