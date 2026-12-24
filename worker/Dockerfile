# المرحلة 1: بناء Katana و Nuclei
FROM python:3.11-slim-bookworm AS go_tools
COPY worker/install_dast_tools.py /tmp/install_dast_tools.py
RUN python3 /tmp/install_dast_tools.py && rm /tmp/install_dast_tools.py && /go/bin/nuclei -version && /go/bin/katana -version
# المرحلة 2: تجهيز Node.js و npm
FROM node:22-bookworm-slim AS node_stage

# المرحلة 3: صورة الفحص النهائية الشاملة
FROM python:3.11-slim-bookworm

ENV PYTHONUTF8=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    NPM_CONFIG_CACHE=/tmp/npm-cache

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    git \
    libstdc++6 \
    nginx \
    php-cli \
    && rm -rf /var/lib/apt/lists/*

COPY --from=go_tools /go/bin/nuclei /usr/local/bin/nuclei
COPY --from=go_tools /go/bin/katana /usr/local/bin/katana

COPY --from=node_stage /usr/local/bin/node /usr/local/bin/node
COPY --from=node_stage /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -sf /usr/local/lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm && \
    ln -sf /usr/local/lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx
RUN npm install -g typescript && rm -rf /tmp/npm-cache

WORKDIR /app
COPY worker/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# بيئة Python معزولة لأدوات إضافية (pip-audit و bandit) دون تعارض مع اعتمادات semgrep
RUN python -m venv /opt/pytools && \
    /opt/pytools/bin/pip install --no-cache-dir pip-audit bandit && \
    ln -sf /opt/pytools/bin/pip-audit /usr/local/bin/pip-audit && \
    ln -sf /opt/pytools/bin/bandit /usr/local/bin/bandit

COPY worker/ .
COPY remediator/ ./remediator/
COPY content/ ./content/

CMD ["python", "main.py"]