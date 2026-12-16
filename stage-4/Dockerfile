FROM python:3.12-slim

WORKDIR /app
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
# Package the historical reader and dependency planner with the service.
COPY *.py dashboard.html ./

EXPOSE 8080
CMD ["python", "server.py"]
