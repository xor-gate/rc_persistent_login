# TODO and Considerations

- Web application firewall (WAF)
- Session refreshing using a refresh token, expire after N time in minutes (e.g 1440 for one day)
- Audit logging to plain textfile
- Locking JWT to current IP address (need to keep in mind HTTP proxied X-Forwarded-For IP)
- Roaming (5G) IP rotation refreshing of JWT using a refresh token
 - `ip_old`, `ip_new`: supporting IP rotation between networking switching (e.g WiFi or Ethernet from Cellular 5G)
 - `user_agent_sha256`: crypto hash of the whole 100-250+ bytes of user agent to save cookie data size
 - `session_id`: extra strong server side check if this is a valid session (optional)
 - `refresh_token`: token to refresh the session
- Audit log webgui with button when username == is_admin via `plogin_admin_userlist` where usename is full valid email address
- Audit log JSON webhook (e.g to have another plugin to send email on rejected/expired)
- plogin_secret config: required, give plugin PHP error if not present
- conf options optional: debug_enable
- When `$config['plogin_debug_enable'] = true;` then `http` protocol is allowed
for `$config['plogin_audit_log'] = "";` Otherwise `https` is enfored for remote
audit event logging.
- Disable preferences pane decryption session cookie information wheb debug_enable = false;