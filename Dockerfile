FROM python:3.13-slim

# postgresql-client serve alla sorgente crtsh-pg, che interroga il Postgres
# pubblico di crt.sh (piu' affidabile del suo frontend web).
RUN apt-get update \
 && apt-get install -y --no-install-recommends postgresql-client \
 && rm -rf /var/lib/apt/lists/* \
 && pip install --no-cache-dir httpx==0.28.1 dnspython==2.7.0 \
 && useradd --create-home --uid 10001 ctsub

WORKDIR /app
COPY ctsub.py /app/ctsub.py
RUN chmod 0755 /app/ctsub.py

USER ctsub
EXPOSE 8777

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD python -c "import urllib.request,sys; \
sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8777/healthz',timeout=4).status==200 else 1)"

ENTRYPOINT ["python", "-u", "/app/ctsub.py"]
CMD ["--serve", "--bind", "0.0.0.0", "--port", "8777", "--secure-cookie"]
