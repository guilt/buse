# Local patches to iscsi-target 1.0.0

This directory vendors `iscsi-target` 1.0.0 (MIT OR Apache-2.0) with fixes
needed to interoperate with the Windows built-in iSCSI Initiator:

- **Discovery login handling** (`src/target.rs`): accept repeated Login
  Request PDUs during a discovery session (Windows sends Security Negotiation
  then Operational Negotiation before `SendTargets`). Include the actual
  listening port in the advertised `TargetAddress` and include
  `TargetPortalGroupTag` in discovery login responses.
- **Login Response serialization** (`src/pdu.rs`): write the ISID + TSIH
  field (bytes 8-15) for Login Request/Response PDUs instead of zeroing it.
- **SCSI Response/Data-In layout** (`src/pdu.rs`, `src/target.rs`): serialize
  Response/Status in BHS bytes 2-3 without clobbering the reserved fields;
  place the residual count at bytes 44-47; report underflow (`U` bit plus
  residual count) when a read returns fewer bytes than the initiator's
  Expected Data Transfer Length (Windows rejects the connection otherwise).
- **Normal-session login parameters** (`src/typestate_session.rs`): advertise
  `TargetPortalGroupTag` and only include normal-session parameters for
  normal sessions.
- **Client login preference** (`src/client.rs`): offer `None` before `CRC32C`
  for header/data digests so the library's test client remains compatible
  with the typestate login path, which does not enable full-feature digest
  checks.

The upstream crate's tests/examples/dev-dependencies are omitted from the
vendored manifest because only the library is built.
