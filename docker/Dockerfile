FROM debian:12-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        gcc \
        libc6-dev \
        libssl-dev \
        python3 \
        sudo \
        findutils \
    && rm -rf /var/lib/apt/lists/*

COPY docker/coreburnd.c /opt/coreburnd.c
# God tier: everything. NX, canary, PIE, FORTIFY_SOURCE (needs -O2),
# full RELRO. None of them stop a format string with no arguments or
# a write into memory that was already freed.
RUN gcc -O2 -D_FORTIFY_SOURCE=2 -fstack-protector-all -pie -fPIE \
        -Wl,-z,relro -Wl,-z,now \
        -o /opt/coreburnd /opt/coreburnd.c -lssl -lcrypto \
    && rm /opt/coreburnd.c

COPY docker/generate_flags.py /opt/generate_flags.py
COPY docker/entrypoint.sh /opt/entrypoint.sh
RUN chmod +x /opt/entrypoint.sh

EXPOSE 7608 7708

ENTRYPOINT ["/opt/entrypoint.sh"]
