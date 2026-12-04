# Misc, archives, and digital forensics checklist
tags: misc forensics pcap archive encoding stego

- Start every artifact in `handout/` with deterministic inspection via
  `workspace.inspect` and `workbench.run`: `file`, byte size, magic headers,
  embedded metadata, and archive directory listings (`handout/_unpacked/`).
- For network captures (`.pcap`/`.pcapng`), summarize protocol hierarchy,
  endpoints, DNS/HTTP streams, and exported objects before inspecting raw
  packets.
- For media, documents, or nested archives, check trailing bytes after EOF
  markers, container chunks, EXIF/comment fields, and alternate streams
  before attempting speculative decoding.
- For multi-layer encodings or custom formats, write small reproducible
  Python scripts in `workbench.run` that assert each decoding step against
  checksums or header invariants.
