'use strict';
'require view';
'require rpc';
'require poll';
'require dom';
'require ui';

// The nodes' answers to `clawbula status --json`, by interface; times in
// the answers are milliseconds since the epoch.

const callGetInstances = rpc.declare({
	object: 'luci.clawbula',
	method: 'getInstances'
});

function list(v) {
	return Array.isArray(v) ? v : [];
}

function duration(ms) {
	const s = Math.max(0, Math.floor(ms / 1000));
	if (s < 60)
		return _('%ds').format(s);
	if (s < 3600)
		return _('%dm %ds').format(s / 60, s % 60);
	if (s < 86400)
		return _('%dh %dm').format(s / 3600, (s % 3600) / 60);
	return _('%dd %dh').format(s / 86400, (s % 86400) / 3600);
}

function ago(now, t) {
	return (t == null) ? E('em', [ _('never') ]) : _('%s ago').format(duration(now - t));
}

function expiry(now, t) {
	if (t == null)
		return '-';
	return (t <= now) ? _('expired') : _('in %s').format(duration(t - now));
}

function peerName(peers, addr) {
	const p = peers.find(function(p) { return list(p.vpn_addrs).indexOf(addr) >= 0; });
	return p ? '%s (%s)'.format(p.name, addr) : addr;
}

function endpoint(st, p) {
	if (p.remote)
		return '%s (%s)'.format(p.remote, p.path);
	if (p.relay)
		return _('relayed via %s').format(peerName(list(st.peers), p.relay));
	return E('em', [ _('none') ]);
}

function handlePeerDetails(st, p) {
	const now = st.now;
	ui.showModal(_('Peer %s').format(p.name), [
		ui.itemlist(E([]), [
			_('Overlay addresses'), list(p.vpn_addrs).join(', '),
			_('Role'), p.lighthouse ? _('lighthouse') : _('host'),
			_('Endpoint'), endpoint(st, p),
			_('Groups'), list(p.groups).join(', ') || E('em', [ _('none') ]),
			_('Latest handshake'), ago(now, p.latest_handshake),
			_('Last received'), ago(now, p.last_rx),
			_('Up'), (p.up_since != null) ? duration(now - p.up_since) : '-',
			_('Received'), '%1024mB'.format(p.rx_bytes || 0),
			_('Sent'), '%1024mB'.format(p.tx_bytes || 0),
			_('Relaying for'), list(p.relaying_for).map(function(a) {
				return peerName(list(st.peers), a);
			}).join(', ') || E('em', [ _('none') ]),
			_('Certificate expires'), expiry(now, p.cert_not_after),
			_('Network key'), p.fallback_psk ? _('the second (fallback) key') : _('the first key')
		]),
		E('div', { 'class': 'right' }, [
			E('button', { 'class': 'btn cbi-button', 'click': ui.hideModal }, [ _('Dismiss') ])
		])
	]);
}

function renderPeers(name, st) {
	const t = new ui.Table(
		[ _('Peer'), _('Endpoint'), _('Received'), _('Sent'), _('Latest handshake') ],
		{ id: 'clawbula-peers-' + name },
		E('em', [ _('No tunnels') ]));

	t.update(list(st.peers).map(function(p) {
		return [
			[ p.name, E('div', {
				'style': 'cursor:pointer',
				'click': ui.createHandlerFn(this, handlePeerDetails, st, p)
			}, [
				E('p', [ p.name, p.lighthouse ? ' (%s)'.format(_('lighthouse')) : '' ]),
				E('span', { 'class': 'ifacebadge' }, [ list(p.vpn_addrs).join(', ') ])
			]) ],
			endpoint(st, p),
			[ p.rx_bytes || 0, '%1024mB'.format(p.rx_bytes || 0) ],
			[ p.tx_bytes || 0, '%1024mB'.format(p.tx_bytes || 0) ],
			[ p.latest_handshake || 0, ago(st.now, p.latest_handshake) ]
		];
	}));

	return t.render();
}

function renderInstance(name, st) {
	if (st.error)
		return [ E('h3', [ name ]), E('p', [ _('Error: %s').format(st.error) ]) ];

	const peers = list(st.peers);
	const pending = list(st.handshakes).filter(function(h) { return !h.rekey; });
	const items = [
		_('Node'), st.name,
		_('Overlay networks'), list(st.networks).join(', '),
		_('Network id'), E('code', [ st.network_id ]),
		_('Listening'), list(st.listen).join(', ') || '-',
		_('Role'), st.am_lighthouse ? _('lighthouse') : _('host'),
		_('Lighthouses'), list(st.lighthouses).map(function(a) {
			return peerName(peers, a);
		}).join(', ') || E('em', [ _('none') ]),
		_('Up'), (st.started != null) ? duration(st.now - st.started) : '-',
		_('Certificate expires'), expiry(st.now, st.cert_not_after)
	];
	if (list(st.unsafe_networks).length)
		items.push(_('Routed networks'), list(st.unsafe_networks).join(', '));
	if (st.dns)
		items.push(_('DNS'), st.dns);
	if (pending.length)
		items.push(_('Handshakes in progress'), pending.map(function(h) {
			return _('%s (%d attempts)').format(h.vpn_addr, h.attempts);
		}).join(', '));

	return [
		E('h3', [
			E('span', { 'class': 'ifacebadge' }, [
				E('img', { 'src': L.resource('icons', 'tunnel.png') }), '\xa0', name
			])
		]),
		ui.itemlist(E('div'), items),
		renderPeers(name, st)
	];
}

return view.extend({
	renderInstances: function(instances) {
		const res = [ E('h2', [ _('clawbula') ]) ];

		Object.keys(instances || {}).sort().forEach(function(name) {
			res.push.apply(res, renderInstance(name, instances[name]));
		});

		if (res.length == 1)
			res.push(E('p', { 'class': 'center', 'style': 'margin-top:5em' }, [
				E('em', [ _('No clawbula interface is up.') ])
			]));

		return E([], res);
	},

	render: function() {
		poll.add(L.bind(function() {
			return callGetInstances().then(L.bind(function(instances) {
				dom.content(document.querySelector('#view'), this.renderInstances(instances));
			}, this));
		}, this), 5);

		return E([], [
			E('h2', [ _('clawbula') ]),
			E('p', { 'class': 'center', 'style': 'margin-top:5em' }, [
				E('em', [ _('Loading data…') ])
			])
		]);
	},

	handleReset: null,
	handleSaveApply: null,
	handleSave: null
});
