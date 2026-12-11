FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    DATA_DIR=/data \
    TZ=Asia/Shanghai

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app/ .

VOLUME ["/data"]
EXPOSE 8080

HEALTHCHECK --interval=60s --timeout=5s --start-period=15s --retries=3 \
  CMD python -c "import urllib.request,base64,os;s=os.getenv('WEB_USER','admin')+':'+os.getenv('WEB_PASS','admin');r=urllib.request.Request('http://127.0.0.1:8080/api/status',headers={'Authorization':'Basic '+base64.b64encode(s.encode()).decode()});urllib.request.urlopen(r,timeout=4)"

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8080"]
