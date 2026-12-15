FROM alpine:3.22
RUN apk add --no-cache openssl
COPY build.sh verify.sh /planted/
RUN sh /planted/build.sh
CMD ["sh", "/planted/verify.sh"]
