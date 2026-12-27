FROM python:3.11-slim
WORKDIR /srv/web
COPY pages /srv/web/pages
EXPOSE 8000
CMD ["python", "-m", "http.server", "8000", "--directory", "/srv/web/pages"]
