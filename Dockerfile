FROM python:3.12-slim

WORKDIR /app

COPY pyproject.toml README.md ./
COPY finereport_mcp/ ./finereport_mcp/
COPY static/ ./static/

ARG PIP_INDEX_URL=https://pypi.tuna.tsinghua.edu.cn/simple
RUN apt-get update && apt-get install -y --no-install-recommends tzdata \
    && ln -snf /usr/share/zoneinfo/Asia/Shanghai /etc/localtime \
    && echo Asia/Shanghai > /etc/timezone \
    && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir -i "${PIP_INDEX_URL}" . && mkdir -p /app/data /app/logs /app/backups

EXPOSE 8000

ENV HOST=0.0.0.0 \
    PORT=8000 \
    DB_PATH=/app/data/finereport_mcp.db \
    FR_MCP_WORKERS=1 \
    TZ=Asia/Shanghai

CMD ["finereport-mcp", "serve", "--host", "0.0.0.0", "--port", "8000"]
