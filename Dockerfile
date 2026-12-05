# Étape de build
FROM maven:3.9.6-eclipse-temurin-17 AS builder
WORKDIR /app
# Copie du fichier pom.xml
COPY pom.xml .
RUN mvn -B -q -e -DskipTests dependency:go-offline
# Copie des sources
COPY src ./src
RUN mvn -B -q -DskipTests package

# Importation du module dans keycloak
FROM quay.io/keycloak/keycloak:26.8.2@sha256:7e66a96e4739239070aeaf72e4c5decf0f7f682cfc725b9f7ea2b336eaba38b3
WORKDIR /opt/keycloak
COPY --from=builder /app/target/kc-groupid-mapper-*.jar /opt/keycloak/providers/
RUN /opt/keycloak/bin/kc.sh build
