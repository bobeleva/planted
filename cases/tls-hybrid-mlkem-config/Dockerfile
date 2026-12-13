FROM alpine:3.22
RUN apk add --no-cache openssl
COPY files/openssl.cnf /etc/planted/openssl.cnf
COPY build.sh serve.sh verify.sh /planted/
RUN sh /planted/build.sh
EXPOSE 8443
CMD ["sh", "/planted/serve.sh"]
