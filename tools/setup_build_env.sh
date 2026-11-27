#!/usr/bin/env bash
# One-shot, reproducible build environment for the Спектр APK.
# Survives sandbox resets: everything lives under /home/user/.cache (persistent
# within the sandbox session) and is re-created on demand.
#
#   bash tools/setup_build_env.sh
#
# Installs: Temurin JDK 17, Android SDK platform 34 + build-tools 34.0.0.
set -euo pipefail

ENV_ROOT="${ENV_ROOT:-/home/user/.cache/build-env}"
JDK_DIR="$ENV_ROOT/jdk17"
SDK_DIR="$ENV_ROOT/android-sdk"

mkdir -p "$ENV_ROOT"

# ---------------------------------------------------------------- JDK 17
if [ ! -x "$JDK_DIR/bin/javac" ]; then
  echo "[env] installing Temurin JDK 17 ..."
  case "$(uname -m)" in
    x86_64|amd64) JDK_ARCH="x64" ;;
    aarch64|arm64) JDK_ARCH="aarch64" ;;
    *) echo "unsupported arch"; exit 1 ;;
  esac
  curl -sL --max-time 300 -o /tmp/jdk17.tar.gz \
    "https://github.com/adoptium/temurin17-binaries/releases/download/jdk-17.0.13%2B11/OpenJDK17U-jdk_${JDK_ARCH}_linux_hotspot_17.0.13_11.tar.gz"
  mkdir -p "$JDK_DIR"
  tar -xzf /tmp/jdk17.tar.gz -C "$JDK_DIR" --strip-components=1
  rm -f /tmp/jdk17.tar.gz
fi
export JAVA_HOME="$JDK_DIR"
echo "[env] JDK: $("$JAVA_HOME/bin/java" -version 2>&1 | head -1)"

# ---------------------------------------------------------------- Android SDK
if [ ! -f "$SDK_DIR/platforms/android-34/android.jar" ]; then
  echo "[env] installing Android SDK 34 + build-tools 34.0.0 ..."
  mkdir -p "$SDK_DIR/cmdline-tools" "$SDK_DIR/platforms" "$SDK_DIR/build-tools"
  if [ ! -x "$SDK_DIR/cmdline-tools/latest/bin/sdkmanager" ]; then
    curl -sL --max-time 300 -o /tmp/cmdtools.zip \
      "https://dl.google.com/android/repository/commandlinetools-linux-11076708_latest.zip"
    unzip -q -o /tmp/cmdtools.zip -d "$SDK_DIR/cmdline-tools"
    mv "$SDK_DIR/cmdline-tools/cmdline-tools" "$SDK_DIR/cmdline-tools/latest"
    rm -f /tmp/cmdtools.zip
  fi
  yes | "$SDK_DIR/cmdline-tools/latest/bin/sdkmanager" --sdk_root="$SDK_DIR" \
      "platforms;android-34" "build-tools;34.0.0" >/dev/null
fi
echo "[env] aapt2: $("$SDK_DIR"/build-tools/34.0.0/aapt2 version 2>&1 | head -1)"

# ---------------------------------------------------------------- deps
mkdir -p /home/user/SpektrVPN/app/libs
LIBDIR=/home/user/SpektrVPN/app/libs
[ -s "$LIBDIR/okhttp-4.12.0.jar" ] || curl -sL --max-time 120 -o "$LIBDIR/okhttp-4.12.0.jar" \
  "https://repo1.maven.org/maven2/com/squareup/okhttp3/okhttp/4.12.0/okhttp-4.12.0.jar"
[ -s "$LIBDIR/okio-jvm-3.6.0.jar" ] || curl -sL --max-time 120 -o "$LIBDIR/okio-jvm-3.6.0.jar" \
  "https://repo1.maven.org/maven2/com/squareup/okio/okio-jvm/3.6.0/okio-jvm-3.6.0.jar"
[ -s "$LIBDIR/kotlin-stdlib-1.9.10.jar" ] || curl -sL --max-time 120 -o "$LIBDIR/kotlin-stdlib-1.9.10.jar" \
  "https://repo1.maven.org/maven2/org/jetbrains/kotlin/kotlin-stdlib/1.9.10/kotlin-stdlib-1.9.10.jar"

echo "[env] READY"
echo "  JAVA_HOME=$JAVA_HOME"
echo "  SDK_ROOT=$SDK_DIR"
