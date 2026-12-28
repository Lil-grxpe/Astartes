# Jedi Pwn / Kernel Worker — image lourde dédiée (Système 2, profil compose `pwn`)
# Fournit pwntools, ROPgadget/ropper, z3, angr, capstone/keystone/unicorn,
# seccomp-tools, one_gadget, checksec, gdb + GEF, QEMU-user multi-arch et
# QEMU-system + outils noyau (modinfo/kmod, busybox, cpio, headers).
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    wget \
    unzip \
    xz-utils \
    git \
    file \
    binutils \
    elfutils \
    build-essential \
    gcc \
    g++ \
    gdb \
    gdbserver \
    strace \
    ltrace \
    valgrind \
    patchelf \
    netcat-openbsd \
    socat \
    python3 \
    python3-pip \
    python3-dev \
    python3-venv \
    openjdk-21-jdk \
    ruby \
    ruby-dev \
    libseccomp-dev \
    kmod \
    cpio \
    busybox-static \
    linux-headers-generic \
    pkg-config \
    libcapstone-dev \
    libssl-dev \
    libffi-dev \
    qemu-user \
    qemu-user-static \
    qemu-system-x86 \
    qemu-system-arm \
    qemu-system-misc \
    afl++ \
    clang \
    p7zip-full \
    osslsigncode \
    yara \
    && update-ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Outils RE bonus optionnels (radare2 / checksec) et runtime libFuzzer (clang)
RUN apt-get update && (apt-get install -y --no-install-recommends libclang-rt-dev || apt-get install -y --no-install-recommends libclang-rt-18-dev || true) \
    && (apt-get install -y --no-install-recommends checksec radare2 || true) \
    && rm -rf /var/lib/apt/lists/*

# Node.js 22 (exécution du daemon worker)
RUN curl -fsSL --http1.1 --retry 5 --retry-all-errors https://deb.nodesource.com/setup_22.x | bash - \
    && apt-get install -y --no-install-recommends nodejs \
    && rm -rf /var/lib/apt/lists/*

# Ghidra Headless — vérification SHA-256 obligatoire si l’archive est téléchargée
ENV GHIDRA_VERSION=11.3.1
ENV GHIDRA_HOME=/opt/ghidra
ARG GHIDRA_SHA256=""
RUN if [ -z "$GHIDRA_SHA256" ]; then \
      echo "ERREUR: --build-arg GHIDRA_SHA256=<sha256> est requis pour vérifier l'archive Ghidra." >&2; \
      exit 1; \
    fi \
    && curl -fsSL --http1.1 --retry 8 --retry-all-errors --retry-delay 5 "https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_${GHIDRA_VERSION}_build/ghidra_${GHIDRA_VERSION}_PUBLIC_20250219.zip" -o /tmp/ghidra.zip \
    && echo "${GHIDRA_SHA256}  /tmp/ghidra.zip" | sha256sum -c - \
    && unzip -q /tmp/ghidra.zip -d /opt \
    && mv /opt/ghidra_* /opt/ghidra \
    && rm -f /tmp/ghidra.zip

# Toolchain pwn Python avec versions épinglées (reproductibilité)
RUN pip3 install --no-cache-dir --break-system-packages \
    "pwntools==4.14.1" \
    "ROPGadget==7.6" \
    "ropper==1.13.13" \
    "z3-solver==4.13.0.0" \
    "angr==9.2.150" \
    "capstone==5.0.3" \
    "keystone-engine==0.9.2" \
    "unicorn==2.1.2" \
    "pyelftools==0.31" \
    "pycryptodome==3.21.0" \
    && (pip3 install --no-cache-dir --break-system-packages "checksec.py==0.7.5" || true) \
    && (pip3 install --no-cache-dir --break-system-packages pwninit || true)

# Outils Ruby (seccomp-tools, one_gadget)
RUN gem install --no-document seccomp-tools one_gadget || true

# GEF pour gdb (tag épinglé pour reproductibilité)
ARG GEF_VERSION=2025.01
RUN curl -fsSL "https://raw.githubusercontent.com/hugsy/gef/${GEF_VERSION}/gef.py" -o /opt/gef.py \
    && mkdir -p /etc/gdb \
    && printf 'source /opt/gef.py\n' > /etc/gdb/gdbinit \
    && chmod a+r /opt/gef.py /etc/gdb/gdbinit

RUN groupadd --gid 10001 jedi \
    && useradd --create-home --shell /bin/bash --uid 10001 --gid 10001 jedi

WORKDIR /opt/jedi-worker
COPY jedi-worker.mjs /opt/jedi-worker/jedi-worker.mjs
COPY pe_extract.py /opt/jedi-worker/pe_extract.py
COPY ghidra /opt/jedi-worker/ghidra

RUN chown -R jedi:jedi /opt/jedi-worker \
    && chmod 0750 /opt/jedi-worker \
    && mkdir -p /tmp/jedi-worker-sessions \
    && chown jedi:jedi /tmp/jedi-worker-sessions

# Le worker pwn est réseau-isolé côté compose (internal: true, aucun port publié).
ENV JEDI_QEMU_TIMEOUT_MS=15000
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD pgrep -f jedi-worker.mjs >/dev/null || exit 1

USER jedi
CMD ["node", "/opt/jedi-worker/jedi-worker.mjs"]
