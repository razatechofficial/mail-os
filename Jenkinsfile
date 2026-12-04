// ============================================================================
// CI Pipeline (mailos): Trunk-Based Development + supply-chain gates
//
// Compliance alignment (controls this job implements):
//   NIST SP 800-218 SSDF   — PW.4/PW.7/PW.8: review, test, scan before release
//   NIST SP 800-204D       — scan container ASAP after build, BEFORE registry push
//   CIS Docker / DoD       — minimal image, non-root (Dockerfile); fail on HIGH/CRITICAL
//   OWASP / EO 14028       — CycloneDX SBOM generated for every release artifact
//   SLSA practice          — build once; GitOps pins immutable digest (promote never rebuilds)
//
// Ordered gates (publish is last artifact step before GitOps):
//   1. checkout main
//   2. SemVer check (VERSION, scripts/version-check.sh)
//   3. go mod verify + go vet (default, integration and e2e tags) + unit
//      tests with -race (scripts/ci/pr-gates.sh vet unit, as the PR job)
//   4. govulncheck (call-graph Go vuln DB)
//   5. SAST (gosec HIGH+, G115 excluded)
//   6. source SCA (Trivy fs: vuln + secret)
//   7. Dockerfile lint (hadolint): deployments/Dockerfile
//   8. build image LOCALLY (--pull base): mailos (target server), then the
//      companion image mailos-worker (target worker, same Dockerfile)
//   9. image SCA (Trivy image: vuln + secret) of every image — fail closed
//  10. generate a CycloneDX SBOM per image (archived as evidence)
//  11. push GHCR + resolve the digest of every image
//  12. verify every published digest is pullable
//  13. open a GitOps DEV PR that pins both digests in the one MailOS overlay,
//      applications/mailos/overlays/dev (images mailos and mailos-worker), and
//      squash-merge it to main (Argo tracks main)
//
// Integration and e2e gates run in Jenkinsfile.pr (Multibranch), before merge.
// Promote: gitops ci/Jenkinsfile.promote APP=mailos (same digests).
//
// Jenkins job: Pipeline (not Multibranch), branch */main, script path Jenkinsfile
// ============================================================================

pipeline {
    // Expression (&& / ||) keeps Script Security happy. Do not OR built-in/master:
    // that schedules docker build on the controller VPS.
    agent { label 'linux && docker && amd64 && builder' }

    options {
        skipDefaultCheckout(true)
        timestamps()
        disableConcurrentBuilds()
        buildDiscarder(logRotator(numToKeepStr: '30'))
        timeout(time: 90, unit: 'MINUTES')
    }

    triggers {
        // Job must be configured to build ONLY main.
        githubPush()
    }

    environment {
        REGISTRY    = 'ghcr.io'
        IMAGE_OWNER = 'razatechofficial'
        IMAGE_NAME  = 'mailos'
        IMAGE_REPO  = "${REGISTRY}/${IMAGE_OWNER}/${IMAGE_NAME}"

        // The release's other image, from the same commit and Dockerfile:
        // built, linted, scanned and given an SBOM like mailos, and (unlike
        // IAM's companions) pushed and pinned beside mailos in the overlay.
        COMPANION_IMAGES = 'mailos-worker'

        DOCKERFILE = 'deployments/Dockerfile'

        SOURCE_BRANCH = 'main'
        SOURCE_REPO   = 'https://github.com/razatechofficial/mail-os.git'

        GITHUB_CREDENTIALS_ID = 'gitops-razatechofficial'

        GITOPS_REPO_OWNER  = 'razatechofficial'
        GITOPS_REPO_NAME   = 'gitops'
        GITOPS_REPO_URL    = "https://github.com/${GITOPS_REPO_OWNER}/${GITOPS_REPO_NAME}.git"
        GITOPS_BASE_BRANCH = 'main'
        GITOPS_DIR          = 'gitops-checkout'

        // Debian-based: the unit gate runs -race, which needs cgo.
        GOLANG_IMAGE = 'golang:1.26.11-bookworm@sha256:ea47ee45f1284d60f9cc09cb2c3bb4f508c256b640bd8bb30342ff13d1adcb52'
        TRIVY_IMAGE  = 'aquasec/trivy:0.66.0'
        TRIVY_CACHE_VOLUME = 'mailos-trivy-db-cache'
        HADOLINT_IMAGE = 'hadolint/hadolint:2.12.0-alpine'
        // Same as scripts/ci/pr-gates.sh, so a release scans like a PR.
        GOSEC_VERSION  = 'v2.22.10'
        GOVULNCHECK_VERSION = 'v1.9.0'

        // Digest of image <name> is written to ${DIGEST_FILE}-<name>.
        DIGEST_FILE     = '.ci-image-digest'
        PR_BRANCH_FILE  = '.pr-branch'
        SCAN_REPORT_DIR = 'security-reports'
        CI_REPORT_DIR   = 'ci-reports'
    }

    stages {

        stage('Checkout main') {
            steps {
                // Agent-local git CLI. The Git plugin remotes JGit through the controller
                // ("Selected Git installation does not exist" → Default/JGit) and dies with
                // Unexpected EOF / RequestAbortedException when jenkins-agent1 drops.
                retry(3) {
                    script { cliGitCheckout(env.SOURCE_REPO, env.SOURCE_BRANCH) }
                }
                script {
                    env.IMAGE_SHA_TAG = sh(script: 'git rev-parse HEAD', returnStdout: true).trim()
                    env.GIT_COMMIT_SHORT = env.IMAGE_SHA_TAG.take(7)

                    env.BUILD_DIR = fileExists('go.mod') ? '.' : 'server'
                    if (!fileExists("${env.BUILD_DIR}/${env.DOCKERFILE}")) {
                        error "No Dockerfile at ${env.BUILD_DIR}/${env.DOCKERFILE}"
                    }

                    def exactTag = sh(
                        script: 'git describe --tags --exact-match HEAD 2>/dev/null || true',
                        returnStdout: true
                    ).trim()

                    def appVersion
                    if (exactTag ==~ /^v?\d+\.\d+\.\d+$/) {
                        appVersion = exactTag.replaceFirst(/^v/, '')
                    } else {
                        def base = sh(
                            script: '''#!/usr/bin/env bash
                              if test -f VERSION; then tr -d '[:space:]' < VERSION
                              elif test -f "${BUILD_DIR}/VERSION"; then tr -d '[:space:]' < "${BUILD_DIR}/VERSION"
                              else echo 0.1.0
                              fi
                            ''',
                            returnStdout: true
                        ).trim().replaceFirst(/^v/, '')
                        def m = (base =~ /^(\d+\.\d+\.\d+)/)
                        if (!m) {
                            error "Invalid application version: ${base}"
                        }
                        appVersion = m[0][1]
                    }

                    env.APP_VERSION = appVersion

                    // SemVer release only when HEAD is an exact vMAJOR.MINOR.PATCH tag
                    // matching VERSION. Deploy always uses immutable git SHA (+ digest).
                    def isRelease = (exactTag ==~ /^v\d+\.\d+\.\d+$/) &&
                        (exactTag.replaceFirst(/^v/, '') == appVersion)
                    env.IS_RELEASE = isRelease ? 'true' : 'false'
                    env.IMAGE_SEMVER_TAG = isRelease ? appVersion : 'none'
                    env.IMAGE_SEMVER_V_TAG = isRelease ? "v${appVersion}" : 'none'
                    env.IMAGE_TAG = env.IMAGE_SHA_TAG
                    env.IMAGE_DIGEST = 'none'

                    echo "main@${env.GIT_COMMIT_SHORT} version=${env.APP_VERSION} release=${env.IS_RELEASE} tag=${env.IMAGE_TAG} node=${env.NODE_NAME} labels=${env.NODE_LABELS}"
                }
            }
        }

        stage('SemVer check') {
            steps {
                sh '''#!/usr/bin/env bash
                  set -euo pipefail
                  chmod +x "${BUILD_DIR}/scripts/version-check.sh"
                  "${BUILD_DIR}/scripts/version-check.sh" "${BUILD_DIR}"
                '''
            }
        }

        // SSDF PW.7 / PW.8 — module integrity + vet + unit tests (a skipped
        // test fails the gate, as in the PR job)
        stage('Test') {
            steps {
                sh '''#!/usr/bin/env bash
                  set -euo pipefail
                  cd "${BUILD_DIR}"
                  docker volume create mailos-go-mod-cache >/dev/null
                  docker volume create mailos-go-build-cache >/dev/null
                  docker run --rm \
                    -v "$PWD:/src" -w /src \
                    -v mailos-go-mod-cache:/go/pkg/mod \
                    -v mailos-go-build-cache:/root/.cache/go-build \
                    -e GOCACHE=/root/.cache/go-build \
                    -e GOMODCACHE=/go/pkg/mod \
                    -e GOTOOLCHAIN=local \
                    -e CI_REPORT_DIR="/src/${CI_REPORT_DIR}" \
                    "${GOLANG_IMAGE}" \
                    bash -c '
                      set -euo pipefail
                      go mod verify
                      scripts/ci/pr-gates.sh vet
                      scripts/ci/pr-gates.sh unit
                      chown -R '"$(id -u):$(id -g)"' "$CI_REPORT_DIR" 2>/dev/null || true
                    '
                '''
            }
        }

        // Official Go vuln DB, call-graph aware (complements Trivy SCA)
        stage('govulncheck') {
            steps { goScanGate('govulncheck') }
        }

        // SAST — fail on HIGH+ (SSDF secure coding gate), G115 excluded as in IAM.
        stage('SAST (gosec)') {
            steps { goScanGate('gosec') }
        }

        // SSDF PW.4 / shift-left SCA on source before image build
        stage('Source security scan') {
            steps {
                sh '''#!/usr/bin/env bash
                  set -euo pipefail
                  mkdir -p "${WORKSPACE}/${SCAN_REPORT_DIR}"
                  docker volume create "${TRIVY_CACHE_VOLUME}" >/dev/null
                  set +e
                  docker run --rm \
                    -v "${WORKSPACE}/${BUILD_DIR}:/src:ro" \
                    -v "${TRIVY_CACHE_VOLUME}:/root/.cache/trivy" \
                    -v "${WORKSPACE}/${SCAN_REPORT_DIR}:/out" \
                    "${TRIVY_IMAGE}" \
                    fs \
                    --scanners vuln,secret \
                    --skip-version-check \
                    --exit-code 1 \
                    --severity CRITICAL,HIGH \
                    --ignore-unfixed \
                    --skip-dirs "${CI_REPORT_DIR},${SCAN_REPORT_DIR}" \
                    --format table \
                    --output /out/trivy-fs.txt \
                    /src
                  rc=$?
                  set -e
                  cat "${WORKSPACE}/${SCAN_REPORT_DIR}/trivy-fs.txt" || true
                  exit "${rc}"
                '''
            }
        }

        // CIS Dockerfile hygiene before build (one Dockerfile, both targets)
        stage('Dockerfile lint') {
            steps {
                sh '''#!/usr/bin/env bash
                  set -euo pipefail
                  mkdir -p "${WORKSPACE}/${SCAN_REPORT_DIR}"
                  # Alpine tag has no default ENTRYPOINT — invoke hadolint explicitly.
                  docker run --rm \
                    --entrypoint hadolint \
                    -v "${WORKSPACE}/${BUILD_DIR}/${DOCKERFILE}:/Dockerfile:ro" \
                    "${HADOLINT_IMAGE}" \
                    --failure-threshold warning /Dockerfile \
                    | tee "${WORKSPACE}/${SCAN_REPORT_DIR}/hadolint.txt"
                '''
            }
        }

        // Local only — no registry write until all security gates pass
        stage('Build image (local)') {
            steps {
                sh '''#!/usr/bin/env bash
                  set -euo pipefail
                  cd "${BUILD_DIR}"
                  export DOCKER_BUILDKIT=1
                  docker build --pull \
                    -f "${DOCKERFILE}" \
                    --target server \
                    --build-arg VERSION="${APP_VERSION}" \
                    --build-arg COMMIT="${IMAGE_SHA_TAG}" \
                    -t "${IMAGE_REPO}:${IMAGE_TAG}" \
                    -t "${IMAGE_REPO}:${GIT_COMMIT_SHORT}" \
                    .
                  if [ "${IMAGE_SEMVER_TAG}" != "none" ]; then
                    docker tag "${IMAGE_REPO}:${IMAGE_TAG}" "${IMAGE_REPO}:${IMAGE_SEMVER_TAG}"
                    docker tag "${IMAGE_REPO}:${IMAGE_TAG}" "${IMAGE_REPO}:${IMAGE_SEMVER_V_TAG}"
                  fi
                  echo "Built local image ${IMAGE_REPO}:${IMAGE_TAG} (not published)"
                '''
            }
        }

        // The release's other images, from the same commit, local only.
        stage('Build companion images (local)') {
            steps {
                sh '''#!/usr/bin/env bash
                  set -euo pipefail
                  cd "${BUILD_DIR}"
                  export DOCKER_BUILDKIT=1
                  for name in ${COMPANION_IMAGES}; do
                    case "${name}" in
                      mailos-worker) args=(-f "${DOCKERFILE}" --target worker) ;;
                      *) echo "no build recipe for ${name}" >&2; exit 1 ;;
                    esac
                    repo="${REGISTRY}/${IMAGE_OWNER}/${name}"
                    docker build --pull "${args[@]}" \
                      --build-arg VERSION="${APP_VERSION}" \
                      --build-arg COMMIT="${IMAGE_SHA_TAG}" \
                      -t "${repo}:${IMAGE_TAG}" \
                      -t "${repo}:${GIT_COMMIT_SHORT}" \
                      .
                    if [ "${IMAGE_SEMVER_TAG}" != "none" ]; then
                      docker tag "${repo}:${IMAGE_TAG}" "${repo}:${IMAGE_SEMVER_TAG}"
                      docker tag "${repo}:${IMAGE_TAG}" "${repo}:${IMAGE_SEMVER_V_TAG}"
                    fi
                    echo "Built local image ${repo}:${IMAGE_TAG} (not published)"
                  done
                '''
            }
        }

        // NIST SP 800-204D DEPLOY-REQ-5 — scan ASAP after build, before push.
        // Every image is scanned and reported; any finding fails the stage.
        stage('Image security scan (pre-push)') {
            steps {
                sh '''#!/usr/bin/env bash
                  set -euo pipefail
                  mkdir -p "${WORKSPACE}/${SCAN_REPORT_DIR}"
                  docker volume create "${TRIVY_CACHE_VOLUME}" >/dev/null
                  rc=0
                  for name in ${IMAGE_NAME} ${COMPANION_IMAGES}; do
                    set +e
                    docker run --rm \
                      -v /var/run/docker.sock:/var/run/docker.sock \
                      -v "${TRIVY_CACHE_VOLUME}:/root/.cache/trivy" \
                      -v "${WORKSPACE}/${SCAN_REPORT_DIR}:/out" \
                      "${TRIVY_IMAGE}" \
                      image \
                      --scanners vuln,secret \
                      --skip-version-check \
                      --exit-code 1 \
                      --severity CRITICAL,HIGH \
                      --ignore-unfixed \
                      --format table \
                      --output "/out/trivy-image-${name}.txt" \
                      "${REGISTRY}/${IMAGE_OWNER}/${name}:${IMAGE_TAG}"
                    r=$?
                    set -e
                    echo "== ${name}"
                    cat "${WORKSPACE}/${SCAN_REPORT_DIR}/trivy-image-${name}.txt" || true
                    [ "${r}" -eq 0 ] || rc="${r}"
                  done
                  exit "${rc}"
                '''
            }
        }

        // OWASP / EO 14028 — CycloneDX SBOM for each image of the release
        stage('Generate SBOM') {
            steps {
                sh '''#!/usr/bin/env bash
                  set -euo pipefail
                  mkdir -p "${WORKSPACE}/${SCAN_REPORT_DIR}"
                  artifacts=""
                  for name in ${IMAGE_NAME} ${COMPANION_IMAGES}; do
                    docker run --rm \
                      -v /var/run/docker.sock:/var/run/docker.sock \
                      -v "${TRIVY_CACHE_VOLUME}:/root/.cache/trivy" \
                      -v "${WORKSPACE}/${SCAN_REPORT_DIR}:/out" \
                      "${TRIVY_IMAGE}" \
                      image \
                      --skip-version-check \
                      --format cyclonedx \
                      --output "/out/${name}.cdx.json" \
                      "${REGISTRY}/${IMAGE_OWNER}/${name}:${IMAGE_TAG}"
                    test -s "${WORKSPACE}/${SCAN_REPORT_DIR}/${name}.cdx.json"
                    artifacts="${artifacts}${artifacts:+,}${REGISTRY}/${IMAGE_OWNER}/${name}:${IMAGE_TAG}"
                  done

                  cat > "${WORKSPACE}/${SCAN_REPORT_DIR}/compliance-evidence.txt" <<EOF
artifact=${IMAGE_REPO}:${IMAGE_TAG}
scanned_images=${artifacts}
app_version=${APP_VERSION}
git_commit=${IMAGE_SHA_TAG}
gates=mod_verify,vet,test_race,govulncheck,gosec,source_sca,hadolint,image_sca,sbom,push,digest_verify
policy=fail_on_CRITICAL_HIGH_fixed
sbom_format=CycloneDX
push_policy=only_after_all_gates
gitops_pin=digest
frameworks=NIST_SSDF,NIST_SP_800-204D,CIS_container,OWASP_SBOM,SLSA_build_once_promote
EOF
                '''
                archiveArtifacts artifacts: "${env.SCAN_REPORT_DIR}/**", fingerprint: true, allowEmptyArchive: false
            }
        }

        // Last registry write before GitOps — only after tests + SCA + SBOM
        stage('Push to GHCR (pre-GitOps)') {
            steps {
                withCredentials([usernamePassword(
                    credentialsId: env.GITHUB_CREDENTIALS_ID,
                    usernameVariable: 'GHCR_USER',
                    passwordVariable: 'GHCR_TOKEN'
                )]) {
                    sh '''#!/usr/bin/env bash
                      set +x
                      set -euo pipefail

                      DOCKER_CONFIG_DIR="$(mktemp -d "${WORKSPACE}/.docker-ci.XXXXXX")"
                      export DOCKER_CONFIG_DIR
                      cleanup() {
                        set +x
                        find "${DOCKER_CONFIG_DIR}" -type f -exec shred -u {} + 2>/dev/null \
                          || find "${DOCKER_CONFIG_DIR}" -type f -exec rm -f {} +
                        rm -rf "${DOCKER_CONFIG_DIR}"
                      }
                      trap cleanup EXIT

                      python3 - <<'PY'
import base64, json, os, pathlib
u, t = os.environ["GHCR_USER"], os.environ["GHCR_TOKEN"]
reg, cfg = os.environ["REGISTRY"], pathlib.Path(os.environ["DOCKER_CONFIG_DIR"])
auth = base64.b64encode(f"{u}:{t}".encode()).decode()
(cfg / "config.json").write_text(json.dumps({"auths": {reg: {"auth": auth}}}))
(cfg / "config.json").chmod(0o600)
PY
                      export DOCKER_CONFIG="${DOCKER_CONFIG_DIR}"

                      for name in ${IMAGE_NAME} ${COMPANION_IMAGES}; do
                        repo="${REGISTRY}/${IMAGE_OWNER}/${name}"
                        docker push "${repo}:${IMAGE_TAG}"
                        docker push "${repo}:${GIT_COMMIT_SHORT}"
                        if [ "${IMAGE_SEMVER_TAG}" != "none" ]; then
                          docker push "${repo}:${IMAGE_SEMVER_TAG}"
                          docker push "${repo}:${IMAGE_SEMVER_V_TAG}"
                        fi

                        DIGEST="$(
                          docker image inspect \
                            --format='{{range .RepoDigests}}{{println .}}{{end}}' \
                            "${repo}:${IMAGE_TAG}" |
                          sed -n "s|^${repo}@||p" | head -n 1
                        )"
                        echo "${DIGEST}" | grep -Eq '^sha256:[a-f0-9]{64}$'
                        echo "${DIGEST}" > "${WORKSPACE}/${DIGEST_FILE}-${name}"
                        echo "Pushed immutable digest: ${repo}@${DIGEST}"
                      done
                    '''
                }
                script {
                    env.IMAGE_DIGEST = readFile("${env.WORKSPACE}/${env.DIGEST_FILE}-${env.IMAGE_NAME}").trim()
                    if (!(env.IMAGE_DIGEST ==~ /^sha256:[a-f0-9]{64}$/)) {
                        error "Invalid image digest: ${env.IMAGE_DIGEST}"
                    }
                }
            }
        }

        // Confirm every published digest is what GitOps will pin (no tag mutability surprise)
        stage('Verify published digest') {
            steps {
                withCredentials([usernamePassword(
                    credentialsId: env.GITHUB_CREDENTIALS_ID,
                    usernameVariable: 'GHCR_USER',
                    passwordVariable: 'GHCR_TOKEN'
                )]) {
                    sh '''#!/usr/bin/env bash
                      set +x
                      set -euo pipefail
                      DOCKER_CONFIG_DIR="$(mktemp -d "${WORKSPACE}/.docker-ci.XXXXXX")"
                      export DOCKER_CONFIG_DIR
                      trap 'rm -rf "${DOCKER_CONFIG_DIR}"' EXIT
                      python3 - <<'PY'
import base64, json, os, pathlib
u, t = os.environ["GHCR_USER"], os.environ["GHCR_TOKEN"]
reg, cfg = os.environ["REGISTRY"], pathlib.Path(os.environ["DOCKER_CONFIG_DIR"])
auth = base64.b64encode(f"{u}:{t}".encode()).decode()
(cfg / "config.json").write_text(json.dumps({"auths": {reg: {"auth": auth}}}))
(cfg / "config.json").chmod(0o600)
PY
                      export DOCKER_CONFIG="${DOCKER_CONFIG_DIR}"
                      for name in ${IMAGE_NAME} ${COMPANION_IMAGES}; do
                        repo="${REGISTRY}/${IMAGE_OWNER}/${name}"
                        DIGEST="$(cat "${WORKSPACE}/${DIGEST_FILE}-${name}")"
                        echo "${DIGEST}" | grep -Eq '^sha256:[a-f0-9]{64}$'
                        docker pull "${repo}@${DIGEST}"
                        echo "Verified registry digest pullable: ${repo}@${DIGEST}"
                      done
                    '''
                }
            }
        }

        stage('Create GitOps DEV PR') {
            steps {
                dir(env.GITOPS_DIR) {
                    deleteDir()
                    retry(3) {
                        script { cliGitCheckout(env.GITOPS_REPO_URL, env.GITOPS_BASE_BRANCH) }
                    }
                    sh '''#!/usr/bin/env bash
                      set -euo pipefail
                      rm -f "${WORKSPACE}/${PR_BRANCH_FILE}"

                      BRANCH="ci/mailos-dev-${GIT_COMMIT_SHORT}-${BUILD_NUMBER}"

                      # One DEV overlay for MailOS, as for IAM (applications/iam):
                      # its kustomization pins every image of the release, each
                      # under its own name (mailos, mailos-worker).
                      OVERLAY="applications/mailos/overlays/dev"
                      FILE="${OVERLAY}/kustomization.yaml"
                      test -f "${FILE}"

                      git checkout -B "${BRANCH}"

                      for name in ${IMAGE_NAME} ${COMPANION_IMAGES}; do
                        REPO="${REGISTRY}/${IMAGE_OWNER}/${name}"
                        DIGEST="$(cat "${WORKSPACE}/${DIGEST_FILE}-${name}")"
                        if command -v kustomize >/dev/null 2>&1; then
                          (cd "${OVERLAY}" && kustomize edit set image \
                            "${name}=${REPO}:${IMAGE_TAG}@${DIGEST}")
                        else
                          # Without kustomize: edit only this image's entry. A
                          # file-wide sed would give both images one digest.
                          python3 - "${FILE}" "${name}" "${REPO}" "${IMAGE_TAG}" "${DIGEST}" <<'PY'
import re, sys

path, name, repo, tag, digest = sys.argv[1:6]
lines = open(path, encoding="utf-8").read().split("\\n")
start = None
for i, line in enumerate(lines):
    m = re.match(r"^(\\s*)- name:\\s*['\\"]?([^'\\"\\s#]+)", line)
    if m and m.group(2) == name:
        start, indent = i, len(m.group(1)) + 2
        break
if start is None:
    raise SystemExit(f"no images entry named {name} in {path}")
end = start + 1
while end < len(lines):
    stripped = lines[end].lstrip()
    if stripped and (len(lines[end]) - len(stripped) < indent or stripped.startswith("- ")):
        break
    end += 1
body = [l for l in lines[start + 1:end]
        if not re.match(r"^\\s*(newName|newTag|digest):", l)]
pad = " " * indent
entry = [lines[start], f"{pad}newName: {repo}", f'{pad}newTag: "{tag}"', f"{pad}digest: {digest}"]
lines[start:end] = entry + body
open(path, "w", encoding="utf-8").write("\\n".join(lines))
PY
                        fi
                      done
                      git add "${OVERLAY}"

                      git config user.name "jenkins-ci[bot]"
                      git config user.email "jenkins-ci@razatechofficial.local"

                      if git diff --cached --quiet; then
                        echo "DEV overlay already at these digests; skip PR"
                        exit 0
                      fi

                      git commit -m "chore(dev): bump mailos and mailos-worker to ${IMAGE_TAG}"
                      printf '%s\n' "${BRANCH}" > "${WORKSPACE}/${PR_BRANCH_FILE}"
                    '''
                }
            }
        }

        stage('Push PR + enable auto-merge') {
            when { expression { return fileExists("${env.WORKSPACE}/${env.PR_BRANCH_FILE}") } }
            steps {
                withCredentials([usernamePassword(
                    credentialsId: env.GITHUB_CREDENTIALS_ID,
                    usernameVariable: 'GIT_USERNAME',
                    passwordVariable: 'GIT_PASSWORD'
                )]) {
                    dir(env.GITOPS_DIR) {
                        sh '''#!/usr/bin/env bash
                          set +x
                          set -euo pipefail

                          BRANCH="$(cat "${WORKSPACE}/${PR_BRANCH_FILE}")"

                          ASKPASS="$(mktemp)"
                          trap 'rm -f "${ASKPASS}"' EXIT
                          cat > "${ASKPASS}" <<'EOF'
#!/bin/sh
case "$1" in
  *Username*) printf '%s\n' "$GIT_USERNAME" ;;
  *Password*) printf '%s\n' "$GIT_PASSWORD" ;;
esac
EOF
                          chmod 700 "${ASKPASS}"
                          git remote set-url origin "${GITOPS_REPO_URL}"
                          GIT_TERMINAL_PROMPT=0 GIT_ASKPASS="${ASKPASS}" \
                            git -c credential.helper= push -u origin "HEAD:${BRANCH}"

                          ARTIFACTS=""
                          for name in ${IMAGE_NAME} ${COMPANION_IMAGES}; do
                            ARTIFACTS="${ARTIFACTS}- ${REGISTRY}/${IMAGE_OWNER}/${name}:${IMAGE_TAG}@$(cat "${WORKSPACE}/${DIGEST_FILE}-${name}")
"
                          done

                          BODY_FILE="$(mktemp)"
                          cat > "${BODY_FILE}" <<EOF
Automated DEV bump (build-once / promote-many).

Artifacts (one commit, one Dockerfile)
- App commit: ${IMAGE_SHA_TAG}
- App version: ${APP_VERSION}
${ARTIFACTS}
Overlay
- applications/mailos/overlays/dev (images mailos and mailos-worker)

Compliance gates (all passed before push)
- go mod verify + go vet (default, integration, e2e tags) + unit tests (-race, no skips)
- govulncheck
- gosec SAST (HIGH+)
- Source SCA (Trivy fs vuln+secret, CRITICAL/HIGH fixed)
- Dockerfile lint (hadolint)
- Image SCA (Trivy image vuln+secret, CRITICAL/HIGH fixed): ${IMAGE_NAME} ${COMPANION_IMAGES}
- CycloneDX SBOM per image archived on Jenkins build
- Published digests re-pulled and verified
- GitOps pin uses digest (not mutable tag alone)

Frameworks: NIST SSDF, NIST SP 800-204D, CIS container practices, OWASP SBOM, SLSA build-once-promote

STAGING/PROD: run gitops ci/Jenkinsfile.promote APP=mailos with the same digests (never rebuild).
EOF
                          TITLE="chore(dev): bump mailos and mailos-worker to ${GIT_COMMIT_SHORT}"

                          # --auto only queues a merge when GitHub branch protection /
                          # required checks exist. Without that, it no-ops, the job
                          # still succeeds, and Argo never sees a main commit.
                          # Squash-merge immediately; fail the build if main is unchanged.
                          if command -v gh >/dev/null 2>&1; then
                            export GH_TOKEN="${GIT_PASSWORD}"
                            set +e
                            PR_OUT="$(gh pr create \
                              --repo "${GITOPS_REPO_OWNER}/${GITOPS_REPO_NAME}" \
                              --base "${GITOPS_BASE_BRANCH}" \
                              --head "${BRANCH}" \
                              --title "${TITLE}" \
                              --body-file "${BODY_FILE}" 2>&1)"
                            PR_RC=$?
                            set -e
                            printf '%s\n' "${PR_OUT}"
                            if [ "${PR_RC}" -eq 0 ]; then
                              PR_URL="$(printf '%s\n' "${PR_OUT}" | tail -n 1)"
                            else
                              PR_URL="$(gh pr list \
                                --repo "${GITOPS_REPO_OWNER}/${GITOPS_REPO_NAME}" \
                                --head "${BRANCH}" \
                                --base "${GITOPS_BASE_BRANCH}" \
                                --json url --jq '.[0].url')"
                            fi
                            test -n "${PR_URL}"
                            echo "GitOps PR ${PR_URL}"
                            MERGED=0
                            for ATTEMPT in 1 2 3 4 5 6; do
                              if gh pr merge "${PR_URL}" --squash; then
                                echo "Squash-merged ${PR_URL} into ${GITOPS_BASE_BRANCH}"
                                MERGED=1
                                break
                              fi
                              STATE="$(gh pr view "${PR_URL}" --json state,mergedAt --jq '[.state,.mergedAt]|@tsv' 2>/dev/null || true)"
                              if printf '%s' "${STATE}" | grep -Eq 'MERGED|merged'; then
                                echo "GitOps PR ${PR_URL} already merged"
                                MERGED=1
                                break
                              fi
                              echo "GitOps squash-merge attempt ${ATTEMPT}/6 failed; retrying"
                              sleep $((ATTEMPT * 2))
                            done
                            if [ "${MERGED}" -ne 1 ]; then
                              if gh pr merge "${PR_URL}" --auto --squash; then
                                echo "Auto-merge queued for ${PR_URL} (required checks)"
                              else
                                echo "ERROR: GitOps PR ${PR_URL} was not merged into ${GITOPS_BASE_BRANCH}" >&2
                                exit 1
                              fi
                            fi
                          else
                            python3 - "${GITOPS_REPO_OWNER}" "${GITOPS_REPO_NAME}" "${BRANCH}" \
                              "${GITOPS_BASE_BRANCH}" "${TITLE}" "${BODY_FILE}" "${GIT_PASSWORD}" <<'PY'
import json, sys, time, urllib.error, urllib.request

owner, repo, head, base, title, body_path, token = sys.argv[1:8]
body = open(body_path, encoding="utf-8").read()
headers = {
    "Authorization": f"Bearer {token}",
    "Accept": "application/vnd.github+json",
    "Content-Type": "application/json",
    "User-Agent": "jenkins-mailos-ci",
}

def api(method, url, payload=None):
    data = None if payload is None else json.dumps(payload).encode()
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req) as resp:
            raw = resp.read()
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        raw = e.read()
        parsed = {}
        try:
            parsed = json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            parsed = {"message": raw.decode(errors="replace")}
        return e.code, parsed

def retryable_merge(status, payload):
    if status in (429, 502, 503, 504):
        return True
    if status not in (405, 409):
        return False
    msg = str(payload.get("message", "")).lower()
    return "base branch was modified" in msg or "try the merge again" in msg

def already_merged(number):
    status, data = api(
        "GET",
        f"https://api.github.com/repos/{owner}/{repo}/pulls/{number}",
    )
    return status < 400 and bool(data.get("merged"))

status, pr = api(
    "POST",
    f"https://api.github.com/repos/{owner}/{repo}/pulls",
    {"title": title, "head": head, "base": base, "body": body},
)
if status == 422:
    status, prs = api(
        "GET",
        f"https://api.github.com/repos/{owner}/{repo}/pulls?head={owner}:{head}&base={base}&state=open",
    )
    if status >= 400 or not prs:
        raise SystemExit(f"GitOps PR create failed: {pr}")
    pr = prs[0]
elif status >= 400:
    raise SystemExit(f"GitOps PR create failed ({status}): {pr}")

number = pr.get("number")
url = pr.get("html_url")
print(url)
merge_status, merge_body = 0, {}
for attempt in range(1, 7):
    merge_status, merge_body = api(
        "PUT",
        f"https://api.github.com/repos/{owner}/{repo}/pulls/{number}/merge",
        {"merge_method": "squash", "commit_title": title},
    )
    if merge_status < 400 or already_merged(number):
        print(f"Squash-merged PR #{number} into {base}")
        raise SystemExit(0)
    if not retryable_merge(merge_status, merge_body):
        break
    delay = min(attempt * 2, 15)
    print(
        f"GitOps squash-merge {merge_status} ({merge_body.get('message')}); "
        f"retry {attempt}/6 in {delay}s",
        flush=True,
    )
    time.sleep(delay)
raise SystemExit(f"GitOps squash-merge failed ({merge_status}): {merge_body}")
PY
                          fi
                          rm -f "${BODY_FILE}"
                        '''
                    }
                }
            }
        }
    }

    post {
        success {
            echo """
CI compliance OK
  image:  ${env.IMAGE_REPO}:${env.IMAGE_TAG}
  digest: ${env.IMAGE_REPO}@${env.IMAGE_DIGEST}
  companions: ${env.COMPANION_IMAGES} (digests in the GitOps PR)
  evidence: ${env.BUILD_URL}artifact/${env.SCAN_REPORT_DIR}/
  next: promote via gitops ci/Jenkinsfile.promote APP=mailos (same digests)
"""
        }
        failure {
            echo 'CI failed before or during publish. GHCR/GitOps unchanged unless push stage completed.'
        }
        always {
            archiveArtifacts artifacts: "${env.SCAN_REPORT_DIR}/**,${env.CI_REPORT_DIR}/unit.json", fingerprint: true, allowEmptyArchive: true
        }
        cleanup {
            sh '''#!/usr/bin/env bash
              for name in ${IMAGE_NAME:-} ${COMPANION_IMAGES:-}; do
                repo="${REGISTRY}/${IMAGE_OWNER}/${name}"
                docker rmi "${repo}:${IMAGE_TAG}" "${repo}:${GIT_COMMIT_SHORT}" 2>/dev/null || true
                if [ "${IMAGE_SEMVER_TAG:-none}" != "none" ]; then
                  docker rmi "${repo}:${IMAGE_SEMVER_TAG}" "${repo}:${IMAGE_SEMVER_V_TAG}" 2>/dev/null || true
                fi
              done
              # Reports the Go container wrote as root.
              docker run --rm -v "${WORKSPACE}:/ws" alpine:3.20 \
                sh -c "chown -R $(id -u):$(id -g) /ws/${SCAN_REPORT_DIR} /ws/${BUILD_DIR:-.}/${CI_REPORT_DIR} 2>/dev/null || true" \
                || true
              rm -rf "${WORKSPACE}/.docker-ci."* \
                     "${WORKSPACE}/${DIGEST_FILE}"-* \
                     "${WORKSPACE}/${PR_BRANCH_FILE}" 2>/dev/null || true
            '''
        }
    }
}

// goScanGate runs one gate of scripts/ci/pr-gates.sh (gosec, govulncheck)
// in the Go image; its report lands in SCAN_REPORT_DIR.
def goScanGate(String gate) {
    withEnv(["GATE=${gate}"]) {
        sh '''#!/usr/bin/env bash
          set -euo pipefail
          mkdir -p "${WORKSPACE}/${SCAN_REPORT_DIR}"
          cd "${BUILD_DIR}"
          docker volume create mailos-go-mod-cache >/dev/null
          docker volume create mailos-go-build-cache >/dev/null
          docker run --rm \
            -v "$PWD:/src" -w /src \
            -v mailos-go-mod-cache:/go/pkg/mod \
            -v mailos-go-build-cache:/root/.cache/go-build \
            -v "${WORKSPACE}/${SCAN_REPORT_DIR}:/out" \
            -e GOCACHE=/root/.cache/go-build \
            -e GOMODCACHE=/go/pkg/mod \
            -e GOTOOLCHAIN=local \
            -e GOSEC_VERSION -e GOVULNCHECK_VERSION \
            -e CI_REPORT_DIR=/out \
            "${GOLANG_IMAGE}" \
            bash -c '
              set -euo pipefail
              scripts/ci/pr-gates.sh "$GATE"
              chown -R '"$(id -u):$(id -g)"' /out 2>/dev/null || true
            '
        '''
    }
}

// Clone/fetch with /usr/bin/git on the agent (GIT_ASKPASS). Avoids Git plugin remoting.
def cliGitCheckout(String repoUrl, String branch) {
    withCredentials([usernamePassword(
        credentialsId: env.GITHUB_CREDENTIALS_ID,
        usernameVariable: 'GIT_USERNAME',
        passwordVariable: 'GIT_PASSWORD'
    )]) {
        withEnv(["CLI_GIT_URL=${repoUrl}", "CLI_GIT_BRANCH=${branch}"]) {
            sh '''#!/usr/bin/env bash
              set +x
              set -euo pipefail
              command -v git >/dev/null
              git --version
              ASKPASS="$(mktemp)"
              trap 'rm -f "${ASKPASS}"' EXIT
              cat > "${ASKPASS}" <<'EOF'
#!/bin/sh
case "$1" in
  *Username*) printf '%s\n' "$GIT_USERNAME" ;;
  *Password*) printf '%s\n' "$GIT_PASSWORD" ;;
esac
EOF
              chmod 700 "${ASKPASS}"
              export GIT_TERMINAL_PROMPT=0 GIT_ASKPASS="${ASKPASS}"
              WORKDIR="$(pwd)"
              git_cmd() {
                git -c credential.helper= -c "safe.directory=${WORKDIR}" "$@"
              }
              clone_fresh() {
                docker run --rm -v "${WORKDIR}:/ws" alpine:3.20 \
                  sh -c 'find /ws -mindepth 1 -maxdepth 1 -exec rm -rf {} +' || \
                  find "${WORKDIR}" -mindepth 1 -maxdepth 1 -exec rm -rf {} +
                git_cmd clone --branch "${CLI_GIT_BRANCH}" --single-branch "${CLI_GIT_URL}" .
                git_cmd fetch --tags --force origin
              }
              if [ -d .git ]; then
                git_cmd remote set-url origin "${CLI_GIT_URL}"
                if git_cmd fetch --tags --force --prune origin "${CLI_GIT_BRANCH}" && \
                   git_cmd checkout -f -B "${CLI_GIT_BRANCH}" "origin/${CLI_GIT_BRANCH}"; then
                  git_cmd reset --hard "origin/${CLI_GIT_BRANCH}"
                  git_cmd clean -ffd || true
                else
                  echo "Existing clone unusable; cloning fresh"
                  clone_fresh
                fi
              else
                clone_fresh
              fi
            '''
        }
    }
}
