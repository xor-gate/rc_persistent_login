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
- Remove user agent string check and JWT property(can logout users when browser version is updated), is unnessary because ip_current MUST be checked or else event emitted