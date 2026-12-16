FROM python:3.12-slim

WORKDIR /app
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
COPY server.py validation.py common.py storage.py domain.py planner.py ./

EXPOSE 8080
CMD ["python", "server.py"]
