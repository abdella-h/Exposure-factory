FROM python:3.13-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PORT=8080 \
    DATA_DIR=/data

WORKDIR /srv/exposure

COPY app.py domain.py storage.py validation.py ./

RUN mkdir -p /data

VOLUME ["/data"]
EXPOSE 8080

CMD ["python3", "app.py"]
