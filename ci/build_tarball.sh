#!/usr/bin/env bash
set -euxo pipefail

# Manually build source tarball.
# It may be run via the following command from the folder which contains this script (./rnp/ci-legacy for now):
# docker run -it -v $(pwd):/opt/scripts:ro -v /tmp/rnp-artifacts:/opt/artifacts ghcr.io/rnpgp/ci-rnp-fedora-38-amd64 bash
#
# .. and then typing /opt/scripts/build_tarball.sh v0.17.1

# Paths to cleanup from the RNP repository.
declare -a CLEAN_PATHS=(
    ".cirrus.yml"
    ".clang-format"
    ".codespellrc"
    ".editorconfig"
    ".git"
    ".gitattributes"
    ".github"
    ".gitignore"
    ".gitmodules"
    ".config.yml"
    "_config.yml"
    "ci"
    "ci-legacy"
    "codecov.yml"
    "src/libsexpp/.git"
    "src/libsexpp/.gitattributes"
    "src/libsexpp/.github"
    "src/libsexpp/codecov.yml"
    "src/libsexpp/.gitignore"
    "src/libsexpp/.clangformat"
)

is_version() {
    [[ "$1" =~ ^v[0-9]+(\.[0-9]+)*$ ]]
}

# Check whether artifacts dir exists
RNP_ART="/opt/artifacts"
if [ ! -d "${RNP_ART}" ]; then
    >&2 echo "Error: artifacts dir ${RNP_ART} doesn't exist. Create or mount it before running the script."
    exit 1
fi

# Get the branch or tag name, main by default and setup paths.
RNP_URL="https://github.com/rnpgp/rnp.git"
RNP_REF=${1:-main}
RNP_PATH="/opt/rnp-${RNP_REF}"

# Clone
echo "Cloning ref ${RNP_REF} to ${RNP_PATH}..."
git clone --branch "${RNP_REF}" --depth 1 --single-branch --recurse-submodules "${RNP_URL}" "${RNP_PATH}"

# Emit component manifests for SBOM generation before removing ci/
bash "${RNP_PATH}/ci/write_sbom_manifests.sh" source "${RNP_PATH}" "${RNP_REF}" "${RNP_PATH}"

# Cleanup files which are not needed in the tarball
for path in "${CLEAN_PATHS[@]}"; do
    echo "Removing ${RNP_PATH}/${path}..."
    rm -rf "${RNP_PATH:?}/${path}"
done

# Create tarball

RNP_BLD="/opt/rnp-build"
rm -rf "${RNP_BLD}"
cmake -B "${RNP_BLD}" -DBUILD_SHARED_LIBS=ON -DBUILD_TESTING=OFF "${RNP_PATH}"
cpack -B "${RNP_BLD}" -G TGZ --config "${RNP_BLD}/CPackSourceConfig.cmake"

# Check whether tarball builds
# cpack would use semantic versioning for file names, i.e. rnp-v0.17.1
RNP_TGZ=$(find "${RNP_BLD}" -maxdepth 1 -type f -name '*.tar.gz' | head -n 1)

# Carry the full tag name, prerelease suffix included (rc.N): CMake
# truncates the version to plain X.Y.Z when CPack names the file.
RNP_TGZ_FINAL="${RNP_ART}/rnp-${RNP_REF}.tar.gz"
if [ "$(basename "${RNP_TGZ}")" != "$(basename "${RNP_TGZ_FINAL}")" ]; then
    mv "${RNP_TGZ}" "${RNP_TGZ_FINAL}"
    RNP_TGZ="${RNP_TGZ_FINAL}"
fi
RNP_CHK="/opt/rnp-check"
rm -rf "${RNP_CHK}"
mkdir -p "${RNP_CHK}"

tar -xzf "${RNP_TGZ}" -C "${RNP_CHK}"
RNP_UNP=$(find "${RNP_CHK}" -mindepth 1 -maxdepth 1 -type d | head -n 1)
cmake -B "${RNP_CHK}"/build -DBUILD_SHARED_LIBS=ON -DBUILD_TESTING=ON "${RNP_UNP}"
cmake --build "${RNP_CHK}"/build --parallel "$(nproc)"

# Run the CLI golden and consistency suites on the extracted tarball. The
# tarball carries no git metadata, so tests that depend on git-derived values
# (for example the optional commit timestamp line of `rnpsop version
# --extended`, issue #2833) fail here instead of after the release is
# published.
ctest --test-dir "${RNP_CHK}"/build --output-on-failure --no-tests=error \
      -R '^(cli-golden|cli-consistency)$'

# Generate the source-build CBOM and algorithm capability matrix from the
# same built rnp binary, then validate them before attaching to the release.
RNP_BIN="${RNP_CHK}/build/src/rnp/rnp"
RNP_CBOM="${RNP_ART}/rnp-${RNP_REF}-source-cbom.json"
RNP_MATRIX="${RNP_ART}/rnp-${RNP_REF}-algorithm-capability-matrix.md"
python3 "${RNP_UNP}/tools/generate-cbom.py" \
    --rnp "${RNP_BIN}" --output "${RNP_CBOM}"
python3 "${RNP_UNP}/tools/generate-capability-matrix.py" \
    --rnp "${RNP_BIN}" --output "${RNP_MATRIX}"
python3 "${RNP_UNP}/tools/validate_release_metadata.py" \
    "${RNP_CBOM}" --matrix "${RNP_MATRIX}"

# Copy artifacts to the /opt/artifacts (skip when the renamed tarball
# already lives there)
if [ "$(dirname "${RNP_TGZ}")" != "${RNP_ART}" ]; then
    cp "${RNP_TGZ}" "${RNP_ART}"
fi

# Calculate sha256 sums for every generated release artifact
pushd "${RNP_ART}"
RNP_SHA="$(basename "${RNP_TGZ%.tar.gz}.sha256")"
sha256sum "$(basename "${RNP_TGZ}")" > "${RNP_SHA}"
sha256sum "$(basename "${RNP_CBOM}")" > "$(basename "${RNP_CBOM%.json}.json.sha256")"
sha256sum "$(basename "${RNP_MATRIX}")" > "$(basename "${RNP_MATRIX%.md}.md.sha256")"
popd
