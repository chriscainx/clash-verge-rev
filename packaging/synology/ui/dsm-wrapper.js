// Synology DSM 7.2+ native desktop window registration for Clash Verge Rev.
// Uses a relative iframe URL (`webman/3rdparty/clash-verge/index.html?t=...`) so DSM
// Login Portal aliases (`/alias/`) and SPK upgrades work cleanly without stale HTML cache.
Ext.ns('SYNO.SDS.ClashVerge');

Ext.define('SYNO.SDS.ClashVerge.Instance', {
    extend: 'SYNO.SDS.AppInstance',
    appWindowName: 'SYNO.SDS.ClashVerge.MainWindow',
    constructor: function () {
        this.callParent(arguments);
    }
});

Ext.define('SYNO.SDS.ClashVerge.MainWindow', {
    extend: 'SYNO.SDS.AppWindow',
    constructor: function (config) {
        var token = (window.SYNO && SYNO.SDS && SYNO.SDS.Session && SYNO.SDS.Session.SynoToken)
            ? SYNO.SDS.Session.SynoToken
            : '';
        var qs = '?t=' + Date.now() + (token ? ('&SynoToken=' + encodeURIComponent(token)) : '');
        var isLight = window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches;
        var bg = isLight ? '#f5f5f5' : '#2e303d';
        var cfg = Ext.apply(
            {
                resizable: true,
                maximizable: true,
                minimizable: true,
                width: 1160,
                height: 760,
                minWidth: 820,
                minHeight: 560,
                layout: 'fit',
                border: false,
                cls: 'syno-app-clash-verge-wrapper',
                items: [
                    {
                        xtype: 'box',
                        autoEl: {
                            tag: 'iframe',
                            src: 'webman/3rdparty/clash-verge/index.html' + qs,
                            frameborder: '0',
                            allow: 'clipboard-write',
                            style: 'width:100%; height:100%; border:none; display:block; background:' + bg + ';'
                        }
                    }
                ]
            },
            config
        );
        this.callParent([cfg]);
    },
    onOpen: function (info) {
        this.callParent([info]);
    },
    onRequest: function (info) {
        this.onOpen(info);
    }
});
