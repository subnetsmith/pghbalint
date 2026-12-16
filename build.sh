#!/bin/sh
# Build and test pghbalint with only a JDK (17 or newer). Output: pghbalint.jar
set -e
cd "$(dirname "$0")"
BIN="${JAVA_HOME:+$JAVA_HOME/bin/}"

rm -rf build
"${BIN}javac" --release 17 -encoding UTF-8 -d build/test src/pghbalint/*.java test/pghbalint/*.java
"${BIN}java" -ea -cp build/test pghbalint.Tests

"${BIN}javac" --release 17 -encoding UTF-8 -d build/classes src/pghbalint/*.java
"${BIN}jar" --create --file pghbalint.jar --main-class pghbalint.Main -C build/classes .
echo "built pghbalint.jar"
