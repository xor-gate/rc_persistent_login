/**
 * Plugin which provides a persistent login functionality.
 * Also known as "remembery me" or "stay logged in" function.
 * 
 * The rendererd form needs to provide at least:
 * - <input type="checkbox" name="_plogin" id="_plogin" value="1">
 *
 * @version @package_version@
 * @author insaneFactory, Manuel Freiholz
 * @website http://manuel.insanefactory.com/
 * @requires Client side: ECMAScript 6 (ES6)
 */
$(document).ready(function () {
	if (window.rcmail) {

		rcmail.addEventListener('init', function () {

			var html = '';
			var parentElementSelector = 'form';
			var skin = window.rcmail.env.skin;

			// Insert different HTML for different skins.
			if (skin == 'classic' || skin == 'larry') {
				parentElementSelector = '#login-form form table tbody';
				html = `
					<tr>
						<td class="title">` + rcmail.gettext('plogin_rememberme', 'rc_persistent_login') + `</td>
						<td><input type="checkbox" id="_plogin" name="_plogin" value="1"></td>
					</tr>
					<tr id="plogin-hint" style="display: none;">
						<td></td>
						<td class="plogin-hint" style="padding: 5px;">` + rcmail.gettext('plogin_rememberme_hint', 'rc_persistent_login') + `</td>
					</tr>
				`;
			}
			else if (skin == 'elastic') {
				parentElementSelector = '#login-form table tbody';
				html = `
					<tr class="form-group row">
						<td class="title" style="display: none;">
							<label for="rcmloginuser">Username</label>
						</td>
						<td class="input input-group input-group-lg">
							<div class="custom-control custom-switch">
								<input type="checkbox" class="custom-control-input" id="_plogin" name="_plogin" value="1">
								<label class="custom-control-label" for="_plogin">` + rcmail.gettext('plogin_rememberme', 'rc_persistent_login') + `</label>
							</div>
						</td>
					</tr>
					<tr id="plogin-hint" class="form-group row" style="display: none;">
						<td class="plogin-hint" colspan="2">` + rcmail.gettext('plogin_rememberme_hint', 'rc_persistent_login') + `</td>
					</tr>
				`;
			}
			// The default HTML content, for all unknown skins.
			else {
				html = `
					<div id="plogin-container">
						<input id="_plogin" name="_plogin" type="checkbox"  value="1">
						<label for="_plogin" style="display: inline-block;">` + rcmail.gettext('plogin_rememberme', 'rc_persistent_login') + `</label>
						<p id="plogin-hint" class="plogin-hint" style="display: none;">` + rcmail.gettext('plogin_rememberme_hint', 'rc_persistent_login') + `</p>
					</div>
				`;
			}

			// apppend "html" with checkbox to document.
			var element = $(parentElementSelector);
			if (element && element.length !== 0) {
				element.append(html);
			}
			else {
				$('form').append(html);
			}

			// show hint.
			$('#_plogin').click(function () {
				var t = $(this);
				if (t.is(':checked')) {
					$('#plogin-hint').show();
				}
				else {
					$('#plogin-hint').hide();
				}
			});

		});

	} // if (window.rcmail)
});