# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x (the `shadowapi-guard` CLI) | Yes |
| Experimental components (`probe/`, `detector/`, `control-plane/`, `edge-gateway/`, `gateway/`, `dashboard/`) | Best effort, no guarantees |

## Reporting a vulnerability

Please **do not open a public issue** for security problems.

Report them privately through GitHub: open the repository's **Security** tab and choose **Report a vulnerability** ([direct link](https://github.com/Santidelacarrera/ShadowAPI_Guard/security/advisories/new)). Include:

- the affected version or commit;
- steps to reproduce, using synthetic data only;
- the impact you expect.

You should get an acknowledgement within 7 days. Once a fix is available, we will publish an advisory and credit you unless you prefer to stay anonymous.

## Authorized use

ShadowAPI Guard is a defensive tool. The CLI is passive: it only reads the files you give it and never sends traffic to an API.

- Analyze only contracts and traffic captures that you own or are explicitly authorized to assess.
- Traffic captures can contain credentials and personal data. The CLI never prints header or query values, but the capture files themselves stay sensitive: strip or replace secrets before sharing them, and never attach real captures to issues or pull requests.
- The experimental components in this repository include a red-team scanner that **does** send requests. Use it only against systems you are authorized to test, and keep `REDTEAM_ALLOWED_HOSTS` restricted to them.

## Scope

In scope: vulnerabilities in this repository's code, for example a crafted spec or capture that makes the CLI execute code, read files other than the ones given, leak secret values into a report, or hang without bound.

Out of scope: findings that the tool reports about *your* API (those are its purpose), and issues in third-party dependencies that should be reported upstream.
