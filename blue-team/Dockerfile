FROM python:3.10-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    BLUE_LOG_DIR=/var/log/blue

RUN apt-get update \
    && apt-get install -y --no-install-recommends iputils-ping iproute2 procps net-tools wget \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py logger.py detector.py start.sh ./
RUN chmod +x /app/start.sh

EXPOSE 5000

CMD ["/app/start.sh"]
