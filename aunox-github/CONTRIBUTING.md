# Contributing

Bug reports, ideas and pull requests are welcome.

**Reporting a bug.** Say which version of aunox and Graylog you run, what you did, what you
expected and what happened. **Remove real addresses, names, MAC addresses and user names**
from logs and screenshots. For documentation addresses use 192.0.2.0/24, 198.51.100.0/24
and 203.0.113.0/24.

**A log line that is not recognised.** The most useful contribution: open an issue with one
anonymised example of the full message and its fields, and say which product wrote it.

**Pull requests**

- Keep it simple: no build step in the UI, no new dependency without a good reason.
- Texts of the UI go into `ui/i18n/en.json`. Code, comments and documentation are in English.
- Add a test for a new rule or parser, with invented addresses, and run `python -m pytest tests`.
- aunox only watches. Changes that block traffic or change other devices are out of scope.
- Contributions are accepted under the MIT license of the project.

**Translations.** Copy `ui/i18n/en.json` to `ui/i18n/<language>.json` and translate the values.
