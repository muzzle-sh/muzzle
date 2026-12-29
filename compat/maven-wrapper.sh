#!/bin/sh
# REL-COMPAT-011: build a Java project through the Maven wrapper pinned to Maven $1 ("newest":
# the newest Maven 3 release on Maven Central), with a fresh local repository so every
# dependency downloads, in parallel, through the session's proxy.
set -eu
v=$1
if [ "$v" = newest ]; then
  v=$(curl -fsS https://repo.maven.apache.org/maven2/org/apache/maven/apache-maven/maven-metadata.xml \
    | sed -n 's:.*<version>\(3\.[0-9]*\.[0-9]*\)</version>.*:\1:p' | sort -t. -k2,2n -k3,3n | tail -n 1)
fi
echo "maven $v"
cat > pom.xml <<'POM'
<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion>
<groupId>compat</groupId><artifactId>mvnw</artifactId><version>1</version>
<properties><maven.compiler.release>17</maven.compiler.release></properties>
<dependencies>
<dependency><groupId>org.junit.jupiter</groupId><artifactId>junit-jupiter</artifactId><version>5.11.4</version><scope>test</scope></dependency>
<dependency><groupId>com.google.code.gson</groupId><artifactId>gson</artifactId><version>2.13.1</version></dependency>
</dependencies></project>
POM
mkdir -p src/test/java
printf 'import org.junit.jupiter.api.Test;\nclass T { @Test void t() {} }\n' > src/test/java/T.java
mvn -B -q -N wrapper:wrapper -Dmaven="$v"
./mvnw -B package -Dmaven.repo.local="$PWD/.repo"
