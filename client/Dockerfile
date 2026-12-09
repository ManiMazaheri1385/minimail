FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /app

COPY client/ /app/client/

ENTRYPOINT ["python", "-m", "client"]
