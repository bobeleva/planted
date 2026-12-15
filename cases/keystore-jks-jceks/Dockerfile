FROM eclipse-temurin:21-jre-alpine
COPY build.sh verify.sh /planted/
RUN sh /planted/build.sh
CMD ["sh", "/planted/verify.sh"]
