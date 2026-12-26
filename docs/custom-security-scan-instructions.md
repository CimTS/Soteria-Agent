# Extend the audit

Set `CUSTOM_SECURITY_SCAN_INSTRUCTIONS` to a trusted, nonempty UTF-8 file
of up to 8192 bytes. The equivalent action input is
`custom-security-scan-instructions`. Relative paths resolve from the working
directory. Keep your policy outside untrusted changes.

```bash
CUSTOM_SECURITY_SCAN_INSTRUCTIONS=examples/custom-security-scan-instructions.txt \
  python3 -m soteria --diff change.patch
```

The file extends the [review instructions](../soteria/prompts.py) for every
batch. Describe application-specific boundaries, which fields are sensitive
and what a safe change should preserve. The model can only use evidence in
the supplied diff. Keep the existing JSON response format.

See the [example categories](../examples/custom-security-scan-instructions.txt)
and the separate [false-positive policy](custom-filtering-instructions.md).
