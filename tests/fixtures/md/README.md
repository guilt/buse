# md RAID canary fixtures

- `r10-0.img` .. `r10-3.img` — four members of a native Linux md RAID-10 array
  created with `mdadm --create --level=10 --raid-devices=4 --metadata=1.2
  --chunk=64` on 4 MiB loop devices in a Linux guest (layout near=2), with
  tags written through `/dev/md0` at logical offsets 0, 64 KiB and 128 KiB.
- `r10-far-0.img` .. `r10-far-3.img` — native far=2 layout (`--layout=f2`) on
  four 2 MiB loop devices, with tags at logical offsets 0, 64 KiB and 128 KiB.
- `r10-offset-0.img` .. `r10-offset-3.img` — native offset=2 layout
  (`--layout=o2`) on four 2 MiB loop devices, same tags.

- `reshape5-0.img` .. `reshape5-3.img` — four members of a native Linux md
  RAID5 array (metadata 1.2, 64 KiB chunks, 4 MiB loop devices) frozen with
  `sync_action=frozen` during a 3->4 disk reshape at `reshape_position=1920`
  sectors, with `new_offset=-384` sectors. The logical array was filled with a
  deterministic 1 MiB repeating pattern before the reshape started.

`tests/md.rs` assembles each full array and a degraded three-member subset,
checks the tags, and verifies degraded writes reach the surviving copy. It also
assembles the reshape fixture, checks the old 6 MiB capacity and pattern across
both the new-geometry and old-geometry sides of the reshape position, and
writes through both sides.

- `journal-0.img` .. `journal-2.img`, `journal-j.img` — a native Linux md
  RAID5 array (metadata 1.2, 64 KiB chunks, 2 MiB loop devices) with an
  external write-intent journal device created by `mdadm --create
  --write-journal`; the array was set to write-back journal mode and 128 KiB
  of deterministic pattern was written through `/dev/md127` with direct I/O.
  The backing files were copied while the stripes were still pending in the
  journal (data members zero, log holding DATA payload pages). Tests read the
  pattern through the read-only in-memory overlay, replay it writable, and
  verify flush and parity payload handling.
