FROM python:3.12-slim

WORKDIR /app
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
# Include the runtime modules and dashboard from the Stage 4 build context.
COPY *.py dashboard.html ./

EXPOSE 8080
CMD ["python", "server.py"]
