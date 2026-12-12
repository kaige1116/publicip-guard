FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    DATA_DIR=/data \
    TZ=Asia/Shanghai

WORKDIR /app

COPY requirements.txt requirements.lock ./
# 有锁文件就装锁文件（间接依赖也钉死，重建镜像不会因为 starlette/anyio 小版本更新而突然崩）；
# 没有锁文件时才退回 requirements.txt 的直接依赖。
RUN if [ -f requirements.lock ]; then \
      pip install --no-cache-dir -r requirements.lock; \
    else \
      pip install --no-cache-dir -r requirements.txt; \
    fi

COPY app/ .

VOLUME ["/data"]
EXPOSE 8080

HEALTHCHECK --interval=60s --timeout=5s --start-period=15s --retries=3 \
  CMD python -c "import urllib.request,base64,os;s=os.getenv('WEB_USER','admin')+':'+os.getenv('WEB_PASS','admin');r=urllib.request.Request('http://127.0.0.1:8080/api/status',headers={'Authorization':'Basic '+base64.b64encode(s.encode()).decode()});urllib.request.urlopen(r,timeout=4)"

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8080"]
