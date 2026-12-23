# md RAID canary fixtures

- `r10-0.img` .. `r10-3.img` — four members of a native Linux md RAID-10 array
  created with `mdadm --create --level=10 --raid-devices=4 --metadata=1.2
  --chunk=64` on 4 MiB loop devices in a Linux guest (layout near=2), with
  tags written through `/dev/md0` at logical offsets 0, 64 KiB and 128 KiB.
- `r10-far-0.img` .. `r10-far-3.img` — native far=2 layout (`--layout=f2`) on
  four 2 MiB loop devices, with tags at logical offsets 0, 64 KiB and 128 KiB.
- `r10-offset-0.img` .. `r10-offset-3.img` — native offset=2 layout
  (`--layout=o2`) on four 2 MiB loop devices, same tags.

`tests/md.rs` assembles each full array and a degraded three-member subset,
checks the tags, and verifies degraded writes reach the surviving copy.
