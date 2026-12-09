FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /app

RUN apt-get update && \
    apt-get install -y --no-install-recommends iproute2 tcpdump dnsutils && \
    rm -rf /var/lib/apt/lists/*

COPY mailserver/ /app/mailserver/

CMD ["python", "-m", "mailserver"]
