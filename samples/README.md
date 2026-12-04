# Sample logs

`auth.log` is a **synthetic** file made for this project. The events are invented.

IP addresses are from the documentation ranges in [RFC 5737](https://www.rfc-editor.org/rfc/rfc5737):

- `192.0.2.0/24`
- `198.51.100.0/24`
- `203.0.113.0/24`

## Stories in auth.log

1. Fourteen failed `root` logins from `192.0.2.10`, then an accepted login from the same IP. This should trigger "many failures" and "failures then a success".
2. Eight unknown usernames tried from `198.51.100.20`. This should trigger "many unknown usernames".
3. Two failed attempts for `taha` from `203.0.113.5`, then a success 15 minutes later. This should *not* look like a burst at the default settings.
4. One unrelated `kernel` line, plus comments, which the parser should skip.

## Do not commit real logs

Do not add university, work, family, or production logs to this folder. If you want more data, write another synthetic file or export logs from a virtual machine you own and keep that file outside git.
