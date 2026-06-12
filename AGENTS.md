# Deterministic PII Unmasking Proxy

Build an inference proxy that replaces SSNs and payment card numbers with UUID placeholders before inference and restores approved values after generation.

- Reuse a placeholder for repeated occurrences of the same recognized value within a request. Keep mappings scoped to the authorized caller and request, with short retention.
- Restore only exact placeholders from the current request and apply output authorization before returning sensitive values.
- Keep raw identifiers out of logs. Record masking and restoration events in an append-only audit sink and document the storage controls needed to enforce immutability.
- Use synthetic identifiers to verify repeat occurrences, unknown placeholders, cross-request isolation, restoration permissions, and audit behavior.

## Required architecture

Use hexagonal architecture (ports and adapters). Keep policy in the domain and coordinate use cases in the application. Keep external I/O in adapters. Dependencies point toward the domain.

Keep redaction and restoration rules in the core. The inference use case binds the mapping to the request and coordinates detection, model invocation, and audit recording through outbound ports.

## Test data

Use Stripe test card numbers and invented SSN-shaped strings with prefixes the SSA does not assign. Label expected masking behavior for repeated values, formatted variants, lookalike IDs, and placeholders from another request. Use synthetic model outputs to verify restoration decisions. [Stripe test cards](https://docs.stripe.com/testing#cards), [SSA invalid SSN rules](https://secure.ssa.gov/apps10/poms.nsf/lnx/0110201035)

## Repository demos

Use synthetic fixtures. Keep credentials and customer data out of version control. Record which checks ran and which integrations require a live environment.
