FROM python:3.11-slim
WORKDIR /app
COPY server.py /app/server.py
ENV ATTACKER_LOG=/logs/attacker.log
RUN mkdir -p /logs
EXPOSE 8000
CMD ["python", "/app/server.py"]
