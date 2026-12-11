### ⚡ Performance

- **normalized second pass (line scope):** one en dash, no-break space or fullwidth digit next to a
  digit no longer re-runs sixteen of the nineteen document validators over the whole file. They re-run
  only the lines the normalization changed, one line either side (four for PHYSICAL_ADDRESS, six for
  CREDIT_CARD) and, in a table, its header and sampled rows. Measured CPU on 1 MiB of this repository's
  documentation with one `See pages 10–12 for details.` line appended: 16.37 s to 10.42 s, against 8.0 s
  without that line (2.05x to 1.30x); 1,000 files of 1 KB with that line: 17.38 s to 12.19 s, against
  8.2 s without it (2.12x to 1.50x). SECRETS, CLOUD_RESOURCES and SOCIAL_MEDIA still re-run the whole
  document, and SECRETS is most of the cost left. No finding, confidence or suppression hash changes
  (part of [#1114](https://github.com/awslabs/ferret-scan/issues/1114)).
