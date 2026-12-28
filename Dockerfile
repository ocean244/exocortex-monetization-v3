FROM python:3.12-slim
WORKDIR /app
COPY cluster_app.py niches_config.json ./
ENV HOST=0.0.0.0
ENV PORT=8090
ENV DATA_DIR=/app/runtime_data
EXPOSE 8090
CMD ["python3", "-u", "cluster_app.py"]
