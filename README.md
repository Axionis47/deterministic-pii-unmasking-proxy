# Deterministic PII Unmasking Proxy

An inference proxy for teams that need to send text to a model without exposing recognizable US Social Security numbers or payment card numbers. A placeholder is a random-looking UUID that replaces a detected value before the model receives it. Repeated formats of the same identifier receive the same placeholder within one request.

## Why it matters now

An enterprise privacy team may approve model processing for a workflow while requiring sensitive identifiers to stay inside the application boundary. Reversible de-identification allows an authorized recipient to recover a value after processing. The local demo shows that the model receives placeholder text, a reader cannot request restoration, and the audited restorer receives only values linked to the current request. [Google Cloud de-identification and re-identification](https://docs.cloud.google.com/sensitive-data-protection/docs/inspect-sensitive-text-de-identify)

## Run it

Use Python 3.12. Run these commands from this directory.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pii_proxy.demo
.venv/bin/python -m pytest -q
```

The demo sends the fake Stripe card `4242 4242 4242 4242` twice with different formatting. Results use a different UUID for each request. [Stripe test card numbers](https://docs.stripe.com/testing#cards)

| Request | Expected result |
| --- | --- |
| Reader requests masked output | HTTP 200. Both occurrences contain the same `[[PII:<uuid>]]` placeholder. |
| Reader requests restoration | HTTP 403. The proxy records the denial and does not call the model. |
| Restorer requests restoration | HTTP 200. Both occurrences show the formatting of the first occurrence. |

The demo prints audit events containing request IDs, actor IDs, action names, counts, and timestamps. The event schema excludes text and original identifiers.

To run the API directly, set distinct `PII_READER_TOKEN` and `PII_RESTORER_TOKEN` values in the environment and start the service. The local deterministic adapter echoes the masked input.

```sh
.venv/bin/python -m uvicorn pii_proxy.bootstrap:build_app --factory --host 127.0.0.1 --port 8061
```

```sh
curl -fsS http://127.0.0.1:8061/v1/infer \
  -H "Authorization: Bearer $PII_READER_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"text":"Card 4242 4242 4242 4242.","restore":false}'
```

## Follow a request

1. [The HTTP adapter](pii_proxy/adapters/inbound/http.py) authenticates the caller, validates the input, and passes an actor to the use case. A restore flag is a request for the capability the actor already holds.
2. [The inference use case](pii_proxy/application/infer.py) calls [the detector](pii_proxy/adapters/outbound/detector.py) and passes the findings and a fresh secret to [the masking rules](pii_proxy/domain/redaction.py). Those rules derive a unique placeholder from the identifier and that request's secret.
3. The proxy records the masking event and sends only the masked text to [the model adapter](pii_proxy/adapters/outbound/inference.py). The mapping lives in memory for this call and is discarded when the request finishes.
4. The proxy redacts any supported identifiers the model emitted directly. With restore authorization, it replaces only exact placeholders in the current mapping. Unknown or altered placeholders stay opaque. A request that cannot record its audit events fails without returning generated content.

The recognizer covers SSNs formatted as three, two, and four digits and plain nine-digit values labeled SSN. It also covers 13-to-19 digit card numbers in plain or supported grouped forms with valid Luhn checks. Reserved SSN prefixes are accepted by the shape detector to support synthetic tests. [SSA invalid SSN rules](https://secure.ssa.gov/apps10/poms.nsf/lnx/0110201035)

## Optional live integrations

Set `PII_INFERENCE_URL` to a trusted HTTP text inference endpoint that accepts a JSON object with `text` and responds with a JSON object containing `text`. Set `PII_INFERENCE_TOKEN` if the endpoint requires a bearer credential. The built-in adapter uses a ten-second timeout.

For a local run, the audit adapter appends one record to `.state/audit.jsonl` per event. Filesystem administrators can edit or remove that file. For storage-level retention, install `requirements-s3.txt`, set `PII_AUDIT_BUCKET` and `PII_AUDIT_RETENTION_DAYS`, and use an S3 bucket with versioning and Object Lock enabled. Give the app the permissions required to put objects with retention. The [audit adapter](pii_proxy/adapters/outbound/audit.py) sends one object per event with a checksum and explicit compliance-mode retention. The SDK test checks the request contract using a stub. A live storage check requires a configured bucket and matching IAM permissions. [Amazon S3 Object Lock](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html)

The local bearer credentials model two capabilities for demonstration. A shared deployment should establish actor identity with the organization’s identity provider and validate detector coverage against the expected input formats.

## Engineering decisions

Create one placeholder map per request and discard it after use. This limits restoration to the current request. Keep audit events to action metadata and counts. The tests verify that the model receives placeholders and that unauthorized restoration fails.

## Adjacent use cases

An insurer could send claim notes to a summarizer. Reuse masking and controlled restoration. Add detection rules for claim and policy identifiers.

## Verification

The seven local tests passed, including the stubbed Object Lock request. A loopback smoke check also sent a synthetic card through Uvicorn and the HTTP adapter to a local model fixture. The fixture received a placeholder, the authorized response restored the card, and the file audit contained only event metadata. Hosted inference and live S3 retention were outside those checks.

## Project record

The local implementation was first verified on November 25, 2026. The initial commit uses June 12, 2026 as a retrospective portfolio date.
