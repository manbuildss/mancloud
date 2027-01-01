#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
SDK="${ANDROID_HOME:-$HOME/android-sdk}"
PLATFORM_JAR="$SDK/platforms/android-36/android.jar"
BT="$SDK/build-tools/36.1.0"
BUILD="$ROOT/build"
KEYSTORE="${GHOSTDRIVE_KEYSTORE:-$HOME/.gemini/config/ghostdrive-debug.keystore}"

JDK_BIN="$PREFIX/lib/jvm/java-17-openjdk/bin"
export PATH="$JDK_BIN:$PATH"

rm -rf "$BUILD"
mkdir -p "$BUILD/res-flat" "$BUILD/gen" "$BUILD/classes" "$BUILD/dex"

if [ ! -f "$KEYSTORE" ]; then
    mkdir -p "$(dirname "$KEYSTORE")"
    "$JDK_BIN/keytool" -genkeypair -v -keystore "$KEYSTORE" -storepass android -alias ghostdrive -keypass android \
        -keyalg RSA -keysize 2048 -validity 10000 -dname "CN=GHOST Drive,O=AGY,C=IN" >/dev/null 2>&1
fi

AAPT2_BIN="${AAPT2_BIN:-aapt2}"

"$AAPT2_BIN" compile --dir "$ROOT/res" -o "$BUILD/res.zip"
"$AAPT2_BIN" link \
    -o "$BUILD/unaligned.apk" \
    -I "$PLATFORM_JAR" \
    --manifest "$ROOT/AndroidManifest.xml" \
    --java "$BUILD/gen" \
    "$BUILD/res.zip"

"$JDK_BIN/javac" --release 11 -cp "$PLATFORM_JAR" -d "$BUILD/classes" \
    "$BUILD/gen"/com/ghost/teledrive/*.java \
    "$ROOT"/src/com/ghost/teledrive/*.java

"$JDK_BIN/java" -cp "$BT/lib/d8.jar" com.android.tools.r8.D8 \
    --lib "$PLATFORM_JAR" --min-api 26 --output "$BUILD/dex" \
    $(find "$BUILD/classes" -name "*.class")

cp "$BUILD/unaligned.apk" "$BUILD/with-dex.apk"
python -c "import zipfile; z=zipfile.ZipFile('$BUILD/with-dex.apk','a'); z.write('$BUILD/dex/classes.dex','classes.dex'); z.close()"

"$JDK_BIN/java" -jar "$BT/lib/apksigner.jar" sign \
    --ks "$KEYSTORE" --ks-pass pass:android --key-pass pass:android \
    --out "$BUILD/ghostdrive-saf.apk" "$BUILD/with-dex.apk"

ls -lh "$BUILD/ghostdrive-saf.apk"
