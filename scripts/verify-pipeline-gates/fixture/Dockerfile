# The scan gate's test fixture (scripts/verify-pipeline-gates/verify.sh), never deployed and never
# built by CI's images job: one npm package, lodash 4.17.4, whose published HIGH and CRITICAL
# advisories are fixed only in later releases, so the findings never go away. The manifest is kept
# under another name in the repository, so that no dependency scanner takes it for a dependency.
FROM scratch
COPY lodash-4.17.4.json /opt/vulnerable/node_modules/lodash/package.json
