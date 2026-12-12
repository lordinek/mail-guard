FROM python:3.13-slim
WORKDIR /app
COPY mail_guard.py .
# state.json and the log live in /data so they survive restarts
ENV PYTHONUNBUFFERED=1 DATA_DIR=/data
VOLUME /data
CMD ["python", "-I", "-u", "mail_guard.py"]
