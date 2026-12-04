# Object serialization and decoding audit
tags: web serialization pickle yaml json php java

- Identify any structured blob crossing trust boundaries (cookies, hidden
  form fields, queue messages, cache values, import files) and classify its
  encoding (base64, hex, compressed stream, typed binary or text format).
- Review source code with `workspace.inspect` to confirm whether decoders
  enforce strict schemas or safe loaders (for example `json.loads` /
  `yaml.safe_load` versus arbitrary object reconstruction).
- Check whether integrity protection (HMAC or authenticated encryption) is
  verified *before* deserialization rather than after object decoding.
- Compare error messages and type-check failures on minimal malformed inputs
  to confirm which serializer library and version handles the field before
  designing further verification checks.
