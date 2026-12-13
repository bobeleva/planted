FROM python:3.13-alpine
RUN pip install --no-cache-dir "cryptography==50.0.1"
COPY src /app
COPY verify.sh /planted/
CMD ["sh", "/planted/verify.sh"]
