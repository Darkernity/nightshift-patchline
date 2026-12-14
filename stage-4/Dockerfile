FROM python:3.13-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 EXPOSURE_DB=/data/exposure.sqlite3 PORT=8080
RUN mkdir /data && chown 65534:65534 /data
COPY server.py service.py planner.py domain.py validation.py versions.py history.py dependencies.py solver.py dashboard.html ./
USER 65534:65534
EXPOSE 8080
CMD ["python", "server.py"]
