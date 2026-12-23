/**
 * rc_persistent_login preferences: "Sign out all devices" (stateful mode).
 *
 * Posts to the plugin action with Roundcube's request token (CSRF protection).
 */
if (window.rcmail) {
	rcmail.addEventListener('init', function () {
		var button = document.getElementById('plogin-revoke-all');
		if (!button) {
			return;
		}

		var revoke = function () {
			rcmail.http_post('plugin.plogin-revoke-all', {}, rcmail.set_busy(true, 'loading'));
		};

		button.addEventListener('click', function () {
			var message = rcmail.gettext('plogin_revoke_all_confirm', 'rc_persistent_login');
			if (typeof rcmail.confirm_dialog === 'function') {
				rcmail.confirm_dialog(message, 'plogin_revoke_all', revoke);
			}
			else if (window.confirm(message)) {
				revoke();
			}
		});
	});
}
