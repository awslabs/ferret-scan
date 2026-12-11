### 🐛 Bug Fixes

- **creditcard (sentence punctuation):** a card number that ends a sentence is now reported. A `.`,
  `!` or `?` right after the number ends it when the line ends there or white space and then a
  letter or a quotation mark follow, so `My card is <card>.` and `Is the card <card>? yes` report the
  card at the confidence of the same line with a space in place of the mark; before, they reported
  nothing, and `--enable-redaction` left the number in the copy unless the same text was reported
  on another line. `#` before the number (`CC#<card>`) and `&` after it (`?card=<card>&lang=en`)
  are boundaries too. `-`, `.`, `/` and `_` before the number and `/` after it stay refused, so
  negative and decimal literals, path segments and rational literals are still not reported, and
  the digits between a Track 2's `=` and its `?` end sentinel are not taken for a card
  ([#1113](https://github.com/awslabs/ferret-scan/issues/1113), part E1). Findings are only added:
  over the Go 1.27.5 source tree (12,042 files) and the 639-file public test corpus no finding was
  added, lost or rescored, and a suppression rule written by the previous build still matches.
