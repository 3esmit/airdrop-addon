# AirDrop archive fixtures

Created with bsdtar 3.8.9 (libarchive). The single-file archive contains `./sample.txt` with the bytes `apple`. The batch contains `./notes.txt` with `notes` and `./photos/photo.txt` with `photo data`. The files contain no line breaks.

```text
bsdtar --format newc -cf libarchive-newc-file.cpio -C <single-source> ./sample.txt
bsdtar --format newc -cf libarchive-newc-batch.cpio -C <batch-source> .
```
