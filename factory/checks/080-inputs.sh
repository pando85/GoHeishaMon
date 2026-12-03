#!/bin/sh
# check 080: input model acceptance — the pinned-archive requirements, the
# digest gate, the adjacent-tree isolation, and the committed-only staging are
# tested against build.sh itself, not assumed from its text.
#
# Every run here is scratch-only (under $QSCRATCH), partial (FACTORY_STEPS
# stops before compiling: no image produced, no device, no network, no
# escalation), and torn down implicitly because qualify.sh removes $QSCRATCH.
set -eu

BS=$REPO/factory/build.sh
# Same default as build.sh: the archives live here. If the build used a
# different FACTORY_WORK, export it for qualification too; the digest pins
# make a substituted directory harmless as long as the archives match.
WORK=${FACTORY_WORK:-/tmp/opencode}
probe() {
	# probe <name> <expected-fragment> <WORK> <STEPS> — runs build.sh partially
	# and requires it to REFUSE with the fragment in its output.
	name=$1; want=$2; work=$3; steps=$4
	outdir=$QSCRATCH/$name-out
	scr=$QSCRATCH/$name-scratch
	if FACTORY_OUT="$outdir" FACTORY_SCRATCH="$scr" FACTORY_WORK="$work" \
		FACTORY_STEPS="$steps" sh "$BS" > "$QSCRATCH/$name.log" 2>&1; then
		echo "$name: build.sh accepted input it must have refused"
		exit 1
	fi
	grep -qi "$want" "$QSCRATCH/$name.log" || {
		echo "$name: refusal did not say '$want'; log tail:"
		tail -3 "$QSCRATCH/$name.log"
		exit 1
	}
}

# --- 1. missing archives are a refusal, not a tree fallback ------------------
mkdir -p "$QSCRATCH/empty-work"
probe refuse-no-archive "release archive is required" "$QSCRATCH/empty-work" preflight

# --- 2. a misdigested archive is a refusal -----------------------------------
mkdir -p "$QSCRATCH/bad-work"
cp "$WORK/mbedtls-$MBEDTLS_VERSION.tar.bz2" "$QSCRATCH/bad-work/mbedtls-$MBEDTLS_VERSION.tar.bz2" 2>/dev/null ||
	cp "$WORK/mbedtls.tar.bz2" "$QSCRATCH/bad-work/mbedtls-$MBEDTLS_VERSION.tar.bz2"
printf 'tamper' >> "$QSCRATCH/bad-work/mbedtls-$MBEDTLS_VERSION.tar.bz2"
cp "$WORK/coremqtt-$COREMQTT_VERSION.tar.gz" "$QSCRATCH/bad-work/coremqtt-$COREMQTT_VERSION.tar.gz" 2>/dev/null ||
	cp "$WORK/coreMQTT-$COREMQTT_VERSION.tar.gz" "$QSCRATCH/bad-work/coremqtt-$COREMQTT_VERSION.tar.gz"
probe refuse-bad-mbedtls "mbedtls archive.*digest" "$QSCRATCH/bad-work" preflight

# coremqtt alone corrupted: mbedtls passes, coremqtt refusal is what surfaces.
mkdir -p "$QSCRATCH/bad2-work"
cp "$QSCRATCH/bad-work/coremqtt-$COREMQTT_VERSION.tar.gz" "$QSCRATCH/bad2-work/"
printf 'tamper' >> "$QSCRATCH/bad2-work/coremqtt-$COREMQTT_VERSION.tar.gz"
good_mb=$(ls "$WORK/mbedtls-$MBEDTLS_VERSION.tar.bz2" 2>/dev/null || ls "$WORK/mbedtls.tar.bz2")
cp "$good_mb" "$QSCRATCH/bad2-work/mbedtls-$MBEDTLS_VERSION.tar.bz2"
probe refuse-bad-coremqtt "coremqtt archive.*digest" "$QSCRATCH/bad2-work" preflight

# --- 3. adjacent modified trees are never consulted ---------------------------
# A valid archive pair PLUS poisoned source trees with the exact directory
# names the build used to trust (mbedtls-3.6.8/, coremqtt-2.3.1/,
# coreMQTT-2.3.1/). The build must succeed (it needs only the archives) and its
# extracted deps must contain none of the poison.
PW=$QSCRATCH/poison-work
mkdir -p "$PW/mbedtls-$MBEDTLS_VERSION" "$PW/coremqtt-$COREMQTT_VERSION" "$PW/coreMQTT-$COREMQTT_VERSION"
cp "$QSCRATCH/bad2-work/mbedtls-$MBEDTLS_VERSION.tar.bz2" "$PW/"
cp "$QSCRATCH/bad2-work/coremqtt-$COREMQTT_VERSION.tar.gz" "$PW/" 2>/dev/null || true
# bad2's coremqtt is tampered; restore a clean copy for the positive test
if ! sha256sum "$PW/coremqtt-$COREMQTT_VERSION.tar.gz" | cut -d' ' -f1 | grep -qx "$COREMQTT_SHA256"; then
	cp "$WORK/coremqtt-$COREMQTT_VERSION.tar.gz" "$PW/coremqtt-$COREMQTT_VERSION.tar.gz" 2>/dev/null ||
		cp "$WORK/coreMQTT-$COREMQTT_VERSION.tar.gz" "$PW/coremqtt-$COREMQTT_VERSION.tar.gz"
fi
: > "$PW/mbedtls-$MBEDTLS_VERSION/POISON-MBEDTLS-MARKER"
: > "$PW/coremqtt-$COREMQTT_VERSION/POISON-COREMQTT-MARKER"
: > "$PW/coreMQTT-$COREMQTT_VERSION/POISON-COREMQTT-MARKER-CAPS"
if ! FACTORY_OUT="$QSCRATCH/poison-out" FACTORY_SCRATCH="$QSCRATCH/poison-scratch" \
	FACTORY_WORK="$PW" FACTORY_STEPS="preflight,export,extract" \
	sh "$BS" > "$QSCRATCH/poison.log" 2>&1; then
	echo "poison-adjacent run refused although valid archives were present; log tail:"
	tail -5 "$QSCRATCH/poison.log"
	exit 1
fi
for m in mbedtls-$MBEDTLS_VERSION/POISON-MBEDTLS-MARKER \
	coremqtt-$COREMQTT_VERSION/POISON-COREMQTT-MARKER \
	coreMQTT-$COREMQTT_VERSION/POISON-COREMQTT-MARKER-CAPS; do
	# The markers live in the ADJACENT trees only; the deps extraction must be
	# the archive's own content. The caps check catches a case-folded accident.
	base=${m%%/*}
	mk=${m#*/}
	if [ -e "$QSCRATCH/poison-scratch/deps/$base/$mk" ]; then
		echo "deps/$base contains '$mk': the build consumed the adjacent tree, not the archive"
		exit 1
	fi
done
[ -f "$QSCRATCH/poison-scratch/deps/mbedtls-$MBEDTLS_VERSION/CMakeLists.txt" ] || {
	echo "poison-adjacent run produced no mbedtls extraction"
	exit 1
}
[ -f "$QSCRATCH/poison-scratch/deps/coreMQTT-$COREMQTT_VERSION/source/include/core_mqtt.h" ] || {
	echo "poison-adjacent run produced no coreMQTT extraction"
	exit 1
}

# --- 4. the manifest's dependency digests ARE the archive contents ------------
# Recompute the tree digest independently from the verified archive and
# require it to equal what the real build recorded. A build that had used a
# modified tree could not produce this number without also forging the
# (digest-pinned) archive.
tree_digest() {
	find "$1" \( -name 'build-*' -o -name '.git' -o -name '__pycache__' \) -prune -o -type f -printf '%P\n' |
		sort | while read -r f; do
			[ -f "$1/$f" ] && printf '%s %s\n' "$f" "$(sha256sum "$1/$f" | cut -d' ' -f1)"
		done | sha256sum | cut -d' ' -f1
}
REF=$QSCRATCH/ref-extract
mkdir -p "$REF"
tar xjf "$good_mb" -C "$REF"
tar xzf "$WORK/coremqtt-$COREMQTT_VERSION.tar.gz" -C "$REF" 2>/dev/null ||
	tar xzf "$WORK/coreMQTT-$COREMQTT_VERSION.tar.gz" -C "$REF"
ref_mb=$(tree_digest "$REF/mbedtls-$MBEDTLS_VERSION")
ref_cm=$(tree_digest "$REF/coreMQTT-$COREMQTT_VERSION")
man_mb=$(grep '^input_mbedtls_extracted_tree_sha256=' "$OUT/manifest.env" | cut -d= -f2)
man_cm=$(grep '^input_coremqtt_extracted_tree_sha256=' "$OUT/manifest.env" | cut -d= -f2)
[ "$ref_mb" = "$man_mb" ] || { echo "manifest mbedtls tree digest $man_mb != archive-derived $ref_mb"; exit 1; }
[ "$ref_cm" = "$man_cm" ] || { echo "manifest coremqtt tree digest $man_cm != archive-derived $ref_cm"; exit 1; }
# sanity: the digest function is actually content-sensitive (poison one file)
printf 'x\n' >> "$REF/mbedtls-$MBEDTLS_VERSION/README.txt"
[ "$(tree_digest "$REF/mbedtls-$MBEDTLS_VERSION")" != "$man_mb" ] || {
	echo "tree_digest did not react to a content change — the equality above proves nothing"
	exit 1
}

# --- 5. staging reads HEAD only -----------------------------------------------
# Static: no input path may reference the working tree's OS/zig/manager/overlay
# directories. Dynamic spot check: the exported base equals the HEAD blob, and
# the exported kernel is byte-identical to the HEAD blob hash.
if grep -nE '"\$REPO/(OS|zig|manager)|"\$SCRIPT_DIR/overlay' "$BS"; then
	echo "build.sh still reads working-tree inputs (above)"
	exit 1
fi
head_cb=$(git -C "$REPO" show "HEAD:OS/RootFS/usr/bin/check_buttons.sh" | sha256sum | cut -d' ' -f1)
exp_cb=$(sha256sum "$QSCRATCH/poison-scratch/src/OS/RootFS/usr/bin/check_buttons.sh" | cut -d' ' -f1)
[ "$head_cb" = "$exp_cb" ] || { echo "exported base differs from HEAD"; exit 1; }
kern_blob=$(git -C "$REPO" rev-parse "HEAD:OS/Kernel/$KERNEL_NAME")
kern_exp=$(git hash-object "$QSCRATCH/poison-scratch/src/OS/Kernel/$KERNEL_NAME")
[ "$kern_blob" = "$kern_exp" ] || { echo "exported kernel differs from the HEAD blob"; exit 1; }
# The base tree must carry no gitignore'd paths: git archive cannot emit them,
# asserted here on the two the repo ignores inside OS/RootFS.
for g in OS/RootFS/usr/bin/goheishamon OS/RootFS/etc/dropbear/authorized_keys; do
	if [ -e "$QSCRATCH/poison-scratch/$g" ]; then
		echo "export contains gitignore'd path $g"
		exit 1
	fi
done

echo "input model: missing/misdigested archives refused, adjacent trees ignored, manifest digests = archive digests, staging reads HEAD only"
