# ADR-0007: LingoQL integration via a separate compatibility adapter

- Status: accepted
- Context: LingoQL Deploy already invokes Railpack with an existing
  RainbowBuildRequest/Result wire contract; LingoQL needs cache isolation that
  cannot trust client-provided keys.
- Decision: keep LingoPack engine independent; add `lingopack-lingoql` crate
  mirroring wire structs, safely materializing files, merging overrides without
  weakening security, and deriving cache identity solely from trusted auth
  claims or per-job isolated legacy context. Expose CLI adapter commands.
- Consequences: LingoQL can integrate without changing LingoPack core;
  orchestration server/queue is out of scope; binary payloads need future wire
  extension.
