# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub:
**Security → Report a vulnerability** on this repository
(<https://github.com/BenTheCyberOne/Copperhound/security/advisories/new>).
Do not open a public issue for security problems.

Include what you can of:

- the affected component (server API, authentication / SSO, ingest parsers, web UI, CLI);
- the version or commit;
- steps to reproduce, or a proof of concept;
- the impact you expect.

We aim to acknowledge reports within a week. Once a fix is released, we publish an
advisory crediting you, unless you prefer not to be named.

## Supported versions

Only the latest release and the `main` branch receive security fixes.

## Scope

In scope, for example:

- authentication or authorisation bypass, including OIDC, SAML, 2FA, API tokens and
  `CH-HMAC` request signing;
- privilege escalation between roles (`uploader`, `viewer`, `analyst`, `admin`);
- remote code execution, path traversal or file overwrite through uploads or ingest;
- server-side request forgery through notification channels, ticketing targets or
  collectors;
- cross-site scripting or injection in the web UI or generated reports;
- crashes or memory exhaustion from small crafted inputs.

Out of scope:

- the attack paths CopperHound shows in your directory data; those are findings
  about the analysed environment, not vulnerabilities in CopperHound;
- issues that need an `admin` account to misconfigure the server against itself;
- running the server exposed to untrusted networks without TLS, against the
  deployment guidance in [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

## Verifying releases

Releases are built by GitHub Actions from the tagged commit. Every file on a release
has a Sigstore signature bundle (`<file>.sigstore.json`) and a GitHub build-provenance
attestation, and the container image is signed with its SBOM attached. Nothing is
signed with a long-lived key: signatures are tied to the release workflow.

Binaries and SBOMs, with the [GitHub CLI](https://cli.github.com/):

```sh
VERSION=1.0.2   # the release you downloaded
gh attestation verify copperhound-v$VERSION-x86_64-unknown-linux-gnu --repo BenTheCyberOne/Copperhound
```

or with [cosign](https://docs.sigstore.dev/):

```sh
cosign verify-blob copperhound-v$VERSION-x86_64-unknown-linux-gnu \
  --bundle copperhound-v$VERSION-x86_64-unknown-linux-gnu.sigstore.json \
  --certificate-identity-regexp '^https://github.com/BenTheCyberOne/Copperhound/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum --check --ignore-missing SHA256SUMS
```

The container image:

```sh
IMAGE=ghcr.io/benthecyberone/copperhound:$VERSION
cosign verify "$IMAGE" \
  --certificate-identity-regexp '^https://github.com/BenTheCyberOne/Copperhound/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify "oci://$IMAGE" --repo BenTheCyberOne/Copperhound
```

### SBOMs

Each release carries CycloneDX 1.5 SBOMs: `-server.cdx.json` (the `copperhound`
binary), `-agent.cdx.json` (`copperhound-agent`), `-web.cdx.json` (the web UI's
production dependencies) and `-image.cdx.json` (everything in the container image).
The image SBOM is also attached to the image:

```sh
cosign verify-attestation "$IMAGE" --type cyclonedx \
  --certificate-identity-regexp '^https://github.com/BenTheCyberOne/Copperhound/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  | jq -r .payload | base64 -d | jq .predicate > image.cdx.json
```

Binaries are built with `cargo auditable`, so scanners such as grype or trivy can read
their Rust dependencies directly. To make the source SBOMs yourself: `scripts/sbom.sh OUT_DIR`.

### Dependencies

`cargo deny check` (configuration in `deny.toml`) runs on every push: known
vulnerabilities, licences, crate sources, and no OpenSSL. Advisories that do not apply
are listed in `deny.toml` with the reason.

CopperHound is for assessing environments you are authorised to assess. Please test
against your own instance and fabricated data (`scripts/demo_data.py`), not against
other people's deployments.
