# syntax=docker/dockerfile:1

FROM eclipse-temurin:25-jdk-noble AS builder

ARG MAVEN_VERSION=3.9.9

RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends curl ca-certificates; \
    rm -rf /var/lib/apt/lists/*; \
    curl -fsSL "https://archive.apache.org/dist/maven/maven-3/${MAVEN_VERSION}/binaries/apache-maven-${MAVEN_VERSION}-bin.tar.gz" -o /tmp/maven.tar.gz; \
    curl -fsSL "https://archive.apache.org/dist/maven/maven-3/${MAVEN_VERSION}/binaries/apache-maven-${MAVEN_VERSION}-bin.tar.gz.sha512" -o /tmp/maven.tar.gz.sha512; \
    echo "$(cat /tmp/maven.tar.gz.sha512)  /tmp/maven.tar.gz" | sha512sum -c -; \
    mkdir -p /opt/maven; \
    tar -xzf /tmp/maven.tar.gz -C /opt/maven --strip-components=1; \
    ln -s /opt/maven/bin/mvn /usr/local/bin/mvn; \
    rm -f /tmp/maven.tar.gz /tmp/maven.tar.gz.sha512

WORKDIR /build
COPY pom.xml ./
COPY ipn-kernel/ ipn-kernel/
COPY ipn-schema/ ipn-schema/
COPY ipn-ledger/ ipn-ledger/
COPY ipn-iso20022/ ipn-iso20022/
COPY ipn-authority/ ipn-authority/
COPY ipn-finality/ ipn-finality/
COPY ipn-monitoring/ ipn-monitoring/
COPY ipn-witness/ ipn-witness/
COPY ipn-proof/ ipn-proof/
COPY ipn-claims/ ipn-claims/
COPY ipn-gateway/ ipn-gateway/
COPY ipn-clearing/ ipn-clearing/
COPY ipn-operations/ ipn-operations/
COPY ipn-portal/ ipn-portal/
COPY ipn-app/ ipn-app/
COPY ipn-verification/pom.xml ipn-verification/pom.xml

RUN mvn -B -DskipTests -pl ipn-app -am package

FROM eclipse-temurin:25-jre-noble AS runtime

RUN set -eux; \
    groupadd --gid 10001 --system elepay; \
    useradd --uid 10001 --gid 10001 --system --no-create-home --shell /usr/sbin/nologin elepay; \
    mkdir -p /opt/elepay/lib /opt/elepay/portals

COPY --from=builder --chown=root:root --chmod=0444 /build/ipn-app/target/ipn-app.jar /opt/elepay/ipn-app.jar
COPY --from=builder --chown=root:root --chmod=0444 /build/ipn-app/target/lib/ /opt/elepay/lib/
COPY --chown=root:root --chmod=0444 \
    portals/index.html \
    portals/portal.css \
    portals/portal.js \
    portals/portal-model.mjs \
    /opt/elepay/portals/

ENV TMPDIR=/tmp
WORKDIR /opt/elepay
USER 10001:10001

ENTRYPOINT ["java", "-XX:+ExitOnOutOfMemoryError", "-cp", "/opt/elepay/ipn-app.jar:/opt/elepay/lib/*", "com.elepay.ipn.app.Ipn"]
