#!/usr/bin/env bash
# Build the Phoenix Channels Workbench Burp extension without Gradle, using javac + jar.
# Produces: build/phoenix-channels-workbench.jar  (load this in Burp: Extensions > Add > Java)
set -euo pipefail

cd "$(dirname "$0")"

MONTOYA_VERSION="${MONTOYA_VERSION:-2026.7}"
MONTOYA_JAR="libs/montoya-api-${MONTOYA_VERSION}.jar"
MAVEN_URL="https://repo1.maven.org/maven2/net/portswigger/burp/extensions/montoya-api/${MONTOYA_VERSION}/montoya-api-${MONTOYA_VERSION}.jar"

mkdir -p libs
# Start from a clean class output so deleted/renamed sources never linger in the jar.
rm -rf build/classes
mkdir -p build/classes

if [ ! -f "$MONTOYA_JAR" ]; then
  echo ">> Downloading montoya-api ${MONTOYA_VERSION} ..."
  curl -fsSL -o "$MONTOYA_JAR" "$MAVEN_URL"
fi

echo ">> Compiling ..."
find src/main/java -name '*.java' > build/sources.txt
javac --release 17 -encoding UTF-8 -d build/classes -cp "$MONTOYA_JAR" @build/sources.txt

echo ">> Packaging phoenix-channels-workbench.jar (montoya-api is provided by Burp, not bundled) ..."
jar cf build/phoenix-channels-workbench.jar -C build/classes .

echo ">> Done: $(pwd)/build/phoenix-channels-workbench.jar"
