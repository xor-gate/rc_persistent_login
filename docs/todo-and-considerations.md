# TODO and considerations

- Remove the User-Agent check and its JWT claim. A browser update changes the
  User-Agent and signs users out. It is unnecessary if `roam_ipcurrent` is
  always checked or an audit event is emitted.
- Web application firewall (WAF) guidance.
- Audit log web UI for administrators listed in a `plogin_admin_userlist`
  option, where each entry is a full, valid email address.
- Optional per-user revocation (see PL-06 in
  [SECURITY_AUDIT.md](../SECURITY_AUDIT.md)), for example a "tokens valid after"
  timestamp in the Roundcube user preferences.
