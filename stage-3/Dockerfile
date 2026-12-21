FROM python:3.12-slim
WORKDIR /app
COPY server.py /app/server.py
COPY versions.py dashboard.html /app/
COPY planner.py /app/
RUN mkdir /data
ENV PORT=8080 EXPOSURE_DB=/data/exposure.sqlite3 PYTHONUNBUFFERED=1
EXPOSE 8080
CMD ["python", "/app/server.py"]
