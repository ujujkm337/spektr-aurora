#!/usr/bin/env bash
# Спектр v3.0.2 — CommonNet-aware DNS, separated Google service routes + Xray diagnostics.
set -euo pipefail

PROJECT_DIR="${PROJECT_DIR:-/home/user/SpektrVPN}"
APP_DIR="$PROJECT_DIR/app"
LIBDIR="$APP_DIR/libs"
JAVA_HOME="${JAVA_HOME:-/home/user/.cache/build-env/jdk17}"
SDK_ROOT="${SDK_ROOT:-/home/user/.cache/build-env/android-sdk}"
BUILD_TOOLS="$SDK_ROOT/build-tools/34.0.0"
ANDROID_JAR="$SDK_ROOT/platforms/android-34/android.jar"
WORK_DIR="${WORK_DIR:-/home/user/.cache/apk-build}"
VERSION_CODE="302"
VERSION_NAME="3.0.2-Aurora"
OUT_APK="${OUT_APK:-/home/user/Spektr-Aurora-SmartVPN-v3.0.2.apk}"

[ -x "$JAVA_HOME/bin/javac" ] || { echo "ERROR: run tools/setup_build_env.sh first"; exit 1; }

rm -rf "$WORK_DIR"; mkdir -p "$WORK_DIR"/{compiled_res,gen,classes,dex,jar_res,jni}

echo "[1/9] aapt2 compile"
"$BUILD_TOOLS/aapt2" compile --dir "$APP_DIR/src/main/res" -o "$WORK_DIR/compiled_res/res.zip"

echo "[2/9] aapt2 link (+ R.java)"
"$BUILD_TOOLS/aapt2" link \
  -I "$ANDROID_JAR" \
  --manifest "$APP_DIR/src/main/AndroidManifest.xml" \
  --java "$WORK_DIR/gen" \
  --min-sdk-version 24 --target-sdk-version 34 \
  --version-code "$VERSION_CODE" --version-name "$VERSION_NAME" \
  --auto-add-overlay \
  -o "$WORK_DIR/base.apk" "$WORK_DIR/compiled_res/res.zip"

echo "[3/9] javac"
LIB_CP="$LIBDIR/okhttp-4.12.0.jar:$LIBDIR/okio-jvm-3.6.0.jar:$LIBDIR/kotlin-stdlib-1.9.10.jar:$LIBDIR/libv2ray.jar:$LIBDIR/tor-android.jar:$LIBDIR/jtorctl.jar"
find "$APP_DIR/src/main/java" "$WORK_DIR/gen" -name "*.java" > "$WORK_DIR/sources.txt"
"$JAVA_HOME/bin/javac" -encoding UTF-8 -source 11 -target 11 -nowarn \
  -cp "$ANDROID_JAR:$LIB_CP" -d "$WORK_DIR/classes" @"$WORK_DIR/sources.txt"

echo "[4/9] jar app classes"
(cd "$WORK_DIR/classes" && "$JAVA_HOME/bin/jar" cf "$WORK_DIR/app.jar" .)

echo "[5/9] d8 dex (two groups -> classes.dex + classes2.dex)"
# D8 has no --multidex flag in this build-tools; the reliable way to get a
# multidex APK is to dex independent jar groups separately. Android 5+ loads
# classes2.dex natively (minSdk 24 here), and tor/tor-control do not depend on
# okhttp or on each other's dex.
mkdir -p "$WORK_DIR/dexout1" "$WORK_DIR/dexout2"
JAVA_HOME="$JAVA_HOME" PATH="$JAVA_HOME/bin:$PATH" "$BUILD_TOOLS/d8" \
  --release --min-api 24 --lib "$ANDROID_JAR" \
  --output "$WORK_DIR/dexout1" \
  "$WORK_DIR/app.jar" \
  "$LIBDIR/libv2ray.jar" \
  "$LIBDIR/tor-android.jar" "$LIBDIR/jtorctl.jar"

JAVA_HOME="$JAVA_HOME" PATH="$JAVA_HOME/bin:$PATH" "$BUILD_TOOLS/d8" \
  --release --min-api 24 --lib "$ANDROID_JAR" \
  --output "$WORK_DIR/dexout2" \
  "$LIBDIR/okhttp-4.12.0.jar" "$LIBDIR/okio-jvm-3.6.0.jar" \
  "$LIBDIR/kotlin-stdlib-1.9.10.jar"

[ -f "$WORK_DIR/dexout2/classes.dex" ] && mv "$WORK_DIR/dexout2/classes.dex" "$WORK_DIR/dexout1/classes2.dex"

echo "[6/9] package dex + native libs"
cp "$WORK_DIR/base.apk" "$WORK_DIR/unsigned.apk"
(cd "$WORK_DIR/dexout1" && zip -q -0 "$WORK_DIR/unsigned.apk" classes*.dex)

# --- Xray core (libgojni.so) ---
if [ ! -f "$WORK_DIR/jni/libgojni.so.arm64" ]; then
  if [ -f "$LIBDIR/native-libs.tar.gz" ]; then
    tar -xzf "$LIBDIR/native-libs.tar.gz" -C "$WORK_DIR/jni"
    mv "$WORK_DIR/jni/arm64-v8a.so" "$WORK_DIR/jni/libgojni.so.arm64"
    mv "$WORK_DIR/jni/armeabi-v7a.so" "$WORK_DIR/jni/libgojni.so.armv7"
  elif [ -f "/home/user/Spektr-Aurora-SmartVPN-v2.0.apk" ]; then
    (cd "$WORK_DIR/jni" && unzip -q -o /home/user/Spektr-Aurora-SmartVPN-v2.0.apk 'lib/*/libgojni.so')
    mv "$WORK_DIR/jni/lib/arm64-v8a/libgojni.so" "$WORK_DIR/jni/libgojni.so.arm64"
    mv "$WORK_DIR/jni/lib/armeabi-v7a/libgojni.so" "$WORK_DIR/jni/libgojni.so.armv7"
  else
    echo "ERROR: libgojni.so not available"; exit 1
  fi
fi

# --- embedded Tor (libtor.so) ---
if [ ! -f "$WORK_DIR/jni/libtor.so.arm64" ]; then
  if [ -f "$LIBDIR/tor-native.tar.gz" ]; then
    tar -xzf "$LIBDIR/tor-native.tar.gz" -C "$WORK_DIR/jni"
    mv "$WORK_DIR/jni/arm64-v8a.so" "$WORK_DIR/jni/libtor.so.arm64"
    mv "$WORK_DIR/jni/armeabi-v7a.so" "$WORK_DIR/jni/libtor.so.armv7"
  else
    echo "WARN: tor-native.tar.gz missing — shipping without embedded Tor"
  fi
fi

for abi in arm64-v8a armeabi-v7a; do
  mkdir -p "$WORK_DIR/lib/$abi"
  [ -f "$WORK_DIR/jni/libgojni.so.arm64" ] && [ "$abi" = "arm64-v8a" ] && cp "$WORK_DIR/jni/libgojni.so.arm64" "$WORK_DIR/lib/$abi/libgojni.so"
  [ -f "$WORK_DIR/jni/libgojni.so.armv7" ] && [ "$abi" = "armeabi-v7a" ] && cp "$WORK_DIR/jni/libgojni.so.armv7" "$WORK_DIR/lib/$abi/libgojni.so"
  [ -f "$WORK_DIR/jni/libtor.so.arm64" ] && [ "$abi" = "arm64-v8a" ] && cp "$WORK_DIR/jni/libtor.so.arm64" "$WORK_DIR/lib/$abi/libtor.so"
  [ -f "$WORK_DIR/jni/libtor.so.armv7" ] && [ "$abi" = "armeabi-v7a" ] && cp "$WORK_DIR/jni/libtor.so.armv7" "$WORK_DIR/lib/$abi/libtor.so"
done
(cd "$WORK_DIR" && zip -q -0 -r unsigned.apk lib)

unzip -q -o "$LIBDIR/okhttp-4.12.0.jar" "okhttp3/internal/publicsuffix/publicsuffixes.gz" -d "$WORK_DIR/jar_res" || true
(cd "$WORK_DIR/jar_res" && zip -q -r "$WORK_DIR/unsigned.apk" okhttp3)

echo "[7/9] zipalign"
"$BUILD_TOOLS/zipalign" -p -f 4 "$WORK_DIR/unsigned.apk" "$WORK_DIR/aligned.apk"

KEYSTORE="$PROJECT_DIR/spektr-release.jks"
if [ ! -f "$KEYSTORE" ]; then
  "$JAVA_HOME/bin/keytool" -genkeypair -keystore "$KEYSTORE" \
    -storepass spektr2026 -keypass spektr2026 -alias spektr_aurora \
    -keyalg RSA -keysize 2048 -validity 10000 \
    -dname "CN=Spektr Aurora, OU=Mobile, O=Spektr, L=Moscow, S=RU, C=RU"
fi

echo "[8/9] sign (v1+v2+v3)"
JAVA_HOME="$JAVA_HOME" PATH="$JAVA_HOME/bin:$PATH" "$BUILD_TOOLS/apksigner" sign \
  --ks "$KEYSTORE" --ks-key-alias spektr_aurora \
  --ks-pass pass:spektr2026 --key-pass pass:spektr2026 \
  --v1-signing-enabled true --v2-signing-enabled true --v3-signing-enabled true \
  --out "$OUT_APK" "$WORK_DIR/aligned.apk"

echo "[9/9] verify"
JAVA_HOME="$JAVA_HOME" PATH="$JAVA_HOME/bin:$PATH" "$BUILD_TOOLS/apksigner" verify --verbose "$OUT_APK" | sed -n '1,6p'
"$BUILD_TOOLS/aapt2" dump badging "$OUT_APK" | sed -n '1,3p'
echo "--- contents ---"
unzip -l "$OUT_APK" | grep -E "classes.*dex|lib/.*\.so"
ls -lh "$OUT_APK"
