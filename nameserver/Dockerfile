FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /app

RUN apt-get update && \
    apt-get install -y --no-install-recommends dnsutils iproute2 && \
    rm -rf /var/lib/apt/lists/*

COPY nameserver/ /app/nameserver/

CMD ["python", "-m", "nameserver"]
