# Actual synthetic owner relay access-control proof

Use the exact native Linux candidate from the owner-private authorization
runtime PR (#168). The test builds only the pinned official Iroh relay
fixture, then runs source, relay and three receivers under a disposable
network namespace with only loopback. No external address, real token,
model, private key or user ticket is used.

The relay is configured with shared-token admission, not access everyone.
The synthetic source obtains a local verified model and a scoped test
grant. Receivers force the owner relay with no direct IP socket:
unconfigured authorization and an incorrect synthetic token must be
refused with zero verified table/data/origin and zero source payload;
the correct local owner authorization must complete the full synthetic
file through the relay, verify independent full SHA, and revoke the grant.
The fixture locally checks the synthetic token does not appear in Node
status, logs, ticket or saved share state. The test relay uses warning
level logging and checks its log as well; do not enable verbose
configuration/request logging with real bearer credentials.

This demonstrates Iroh's actual admission boundary using the candidate,
not successful protected production deployment, WAN, physical GPU,
or the availability of real owner relay endpoints. Production relay
ownership, TLS, source authorization, rate/connection policy and credential
rotation remain separate. A successful HTTP request to a URL is not proof
of relay admission. No real new source or credential is created.
