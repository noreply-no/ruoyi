# ruoyi Kali 沙箱镜像：Agent 的 bash / 扫描 / 内网工具都在此容器内执行。
# 构建：docker build -f deploy/sandbox/Dockerfile -t ruoyi-sandbox:kali deploy/sandbox
# 使用：RUOYI_SANDBOX_ENABLED=true 启动 ruoyi，首次执行命令时自动创建 ruoyi-sbx-<taskId> 容器。
FROM kalilinux/kali-rolling

ARG DEBIAN_FRONTEND=noninteractive
ARG INSTALL_BROWSER=false
ENV LANG=C.UTF-8 \
    LC_ALL=C.UTF-8 \
    HOME=/root

# 基础与常用攻击工具（Kali 官方源）
RUN apt-get update && \
    apt-get install -y --no-install-recommends --no-install-suggests \
        ca-certificates curl wget git jq unzip \
        python3 python3-pip python3-venv \
        tmux openssh-client sshpass \
        nmap masscan whatweb dnsutils whois netcat-openbsd \
        smbclient ldap-utils nbtscan onesixtyone snmp enum4linux-ng \
        sqlmap nikto hydra dirb gobuster ffuf \
        ruby ruby-dev build-essential libpcap-dev && \
    rm -rf /var/lib/apt/lists/*

# Go 生态扫描器（Kali 源未收录或版本偏旧时补齐）
RUN apt-get update && \
    (apt-get install -y --no-install-recommends nuclei httpx-toolkit || true) && \
    (apt-get install -y --no-install-recommends netexec || pip3 install --no-cache-dir netexec || true) && \
    (apt-get install -y --no-install-recommends evil-winrm || gem install evil-winrm --no-document || true) && \
    rm -rf /var/lib/apt/lists/*

# Python 攻击链（AD / 横向）
RUN pip3 install --no-cache-dir --break-system-packages \
        impacket certipy-ad bloodhound || \
    pip3 install --no-cache-dir impacket certipy-ad bloodhound

# 扩展扫描/审计工具（Kali 源可能调整包名，失败不阻塞构建；缺失时对应工具返回 rc=127）
RUN apt-get update && \
    (apt-get install -y --no-install-recommends \
        subfinder amass dnsx wpscan testssl.sh seclists tcpdump \
        hashcat john binwalk gitleaks feroxbuster || true) && \
    rm -rf /var/lib/apt/lists/*

# 隧道工具（可选，失败不阻塞构建）
RUN (curl -fsSL -o /usr/local/bin/chisel https://github.com/jpillora/chisel/releases/download/v1.10.1/chisel_1.10.1_linux_amd64 && \
     chmod +x /usr/local/bin/chisel) || true

# 浏览器自动化（可选；需要时 --build-arg INSTALL_BROWSER=true）
RUN if [ "$INSTALL_BROWSER" = "true" ]; then \
        apt-get update && apt-get install -y --no-install-recommends chromium && \
        rm -rf /var/lib/apt/lists/*; \
    fi

WORKDIR /workspace
CMD ["sleep", "infinity"]
