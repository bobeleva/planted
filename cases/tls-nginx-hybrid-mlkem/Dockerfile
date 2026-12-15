FROM alpine:3.22
RUN apk add --no-cache nginx openssl
COPY files/nginx.conf /etc/nginx/nginx.conf
COPY build.sh serve.sh verify.sh /planted/
RUN sh /planted/build.sh
EXPOSE 8443
CMD ["sh", "/planted/serve.sh"]
