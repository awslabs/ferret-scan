### 🐛 Bug Fixes

- **image metadata:** a crafted EXIF/TIFF block in a JPEG, PNG, TIFF or WebP file can no longer make the scan
  allocate gigabytes of memory or loop until it is killed. The bounded structure check that HEIC/HEIF files
  already had is now applied to the Exif block of every image format before it is decoded. A block that
  loops, runs past its own length or declares more values than it holds is not decoded, and the file is
  reported as not fully examined (the same disclosure as a HEIC whose Exif item cannot be read), so
  `--fail-on-incomplete` counts it ([#1163](https://github.com/awslabs/ferret-scan/issues/1163)).
  ⚠ A TIFF with more than 16 IFDs in its chain (a long multi-page scan) is now reported as not fully examined
  instead of read.
