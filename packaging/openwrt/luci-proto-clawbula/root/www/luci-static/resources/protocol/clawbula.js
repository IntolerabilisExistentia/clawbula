'use strict';
'require form';
'require network';

network.registerErrorCode('CLAWBULA_CONFIG',
	_('The clawbula config is faulty: logread -e clawbula shows why'));

return network.registerProtocol('clawbula', {
	getI18n: function() {
		return _('clawbula VPN');
	},

	getIfname: function() {
		return this._ubus('l3_device') || this.sid;
	},

	getPackageName: function() {
		return 'clawbula';
	},

	getOpkgPackage: function() {
		return 'clawbula';
	},

	isFloating: function() {
		return true;
	},

	isVirtual: function() {
		return true;
	},

	getDevices: function() {
		return null;
	},

	containsDevice: function(ifname) {
		return (network.getIfnameOf(ifname) == this.getIfname());
	},

	renderFormOptions: function(s) {
		const o = s.taboption('general', form.TextValue, 'config', _('Config'),
			_('The node\'s TOML config; /usr/share/doc/clawbula/config.toml documents every setting. The interface sets <code>tun.dev</code> (its own name) and <code>control.socket</code>.'));
		o.rows = 25;
		o.monospace = true;
		o.wrap = 'off';
		o.rmempty = false;
	}
});
