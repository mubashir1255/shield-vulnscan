FROM python:3.12.16-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

ARG TARGETARCH
RUN apt-get update && apt-get install -y --no-install-recommends \
      nmap unzip curl ca-certificates libpango-1.0-0 libpangoft2-1.0-0 \
    && rm -rf /var/lib/apt/lists/*

RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) digest=ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6 ;; \
      arm64) digest=8044e3d9768ba0a744b2872c1a87e813006f013da97ca9f50f7661a4203bec07 ;; \
      *) exit 1 ;; \
    esac; \
    curl --retry 3 -fsSL "https://github.com/projectdiscovery/nuclei/releases/download/v3.11.1/nuclei_3.11.1_linux_${TARGETARCH}.zip" -o /tmp/nuclei.zip; \
    echo "$digest  /tmp/nuclei.zip" | sha256sum -c -; \
    unzip /tmp/nuclei.zip nuclei -d /usr/local/bin; rm /tmp/nuclei.zip

RUN curl --retry 3 -fsSL https://codeload.github.com/projectdiscovery/nuclei-templates/tar.gz/refs/tags/v10.5.4 -o /tmp/templates.tgz \
    && echo '403b5f3f23386ff59f044f374206125f75d8f777af844c53af12e498a8dc88e2  /tmp/templates.tgz' | sha256sum -c - \
    && mkdir -p /opt/nuclei-templates \
    && tar xzf /tmp/templates.tgz --strip-components=1 -C /opt/nuclei-templates \
    && rm /tmp/templates.tgz
ENV NUCLEI_TEMPLATES=/opt/nuclei-templates
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app
COPY migrations ./migrations
COPY alembic.ini .
RUN useradd --create-home --uid 10001 shield
USER shield
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
