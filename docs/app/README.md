# Public dashboard

GitHub Pages serves this installable read-only dashboard. Data is loaded from the public repository feed. This directory contains no push enrollment or secrets; the separate one-device pilot is unchanged.

When publishing a dashboard release, increment the `cyber-alerts-release` meta tag in `index.html` using `YYYY.MM.DD.NNN`. The open app checks the deployed HTML on launch, return to foreground and approximately once per minute while visible. `Update now` reloads in place. This is not a background push.
