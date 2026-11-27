#!/usr/bin/env bash
# Rebuilds app/libs/libv2ray.jar from the official AndroidLibXrayLite sources.
#
# WHY: the prebuilt classes.jar inside libv2ray.aar crashes d8 (R8 8.2) with
#   "NullPointerException: Cannot invoke String.length()" on go/Seq$GoRefQueue$1.class
# Recompiling the identical sources with javac -source 1.8 -target 1.8 produces a
# jar d8 accepts. The native libgojni.so is untouched.
set -euo pipefail

PROJECT_DIR="${PROJECT_DIR:-/home/user/SpektrVPN}"
JAVA_HOME="${JAVA_HOME:-/tmp/build-env/jdk17}"
SDK_ROOT="${SDK_ROOT:-/tmp/build-env/android-sdk}"
ANDROID_JAR="$SDK_ROOT/platforms/android-34/android.jar"
WORK="${WORK:-/home/user/.cache/libv2ray-src}"
VERSION="v26.11.26"

mkdir -p "$WORK"
cd "$WORK"

if [ ! -f libv2ray-sources.jar ]; then
  echo "[libv2ray] downloading sources $VERSION ..."
  curl -sL --max-time 180 -o libv2ray.aar \
    "https://github.com/2dust/AndroidLibXrayLite/releases/download/$VERSION/libv2ray.aar"
  unzip -q -o libv2ray.aar "classes.jar" -d .
  # sources are shipped in the aar's sources classifier or must be fetched separately
  curl -sL --max-time 180 -o libv2ray-sources.jar \
    "https://github.com/2dust/AndroidLibXrayLite/releases/download/$VERSION/libv2ray-sources.jar" || true
fi

if [ ! -s libv2ray-sources.jar ]; then
  echo "ERROR: libv2ray-sources.jar unavailable"; exit 1
fi

rm -rf src out && mkdir -p src out
unzip -q -o libv2ray-sources.jar -d src

echo "[libv2ray] compiling sources ..."
find src/go src/libv2ray -name '*.java' > sources.txt
"$JAVA_HOME/bin/javac" -encoding UTF-8 -source 1.8 -target 1.8 -nowarn \
  -bootclasspath "$ANDROID_JAR" -cp "$ANDROID_JAR" -d out @sources.txt

"$JAVA_HOME/bin/jar" cf "$PROJECT_DIR/app/libs/libv2ray.jar" -C out .
echo "[libv2ray] wrote $PROJECT_DIR/app/libs/libv2ray.jar"
unzip -l "$PROJECT_DIR/app/libs/libv2ray.jar" | tail -3
