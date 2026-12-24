// Synology DSM 7.2+ native desktop window registration for Clash Verge Rev.
// Embeds /webman/3rdparty/clash-verge/index.html inside a draggable, resizable
// SYNO.SDS.AppWindow so requests reuse the active DSM session & SynoToken with zero extra login.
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
        var tokenQuery = (window.SYNO && SYNO.SDS && SYNO.SDS.Session && SYNO.SDS.Session.SynoToken)
            ? ('?SynoToken=' + encodeURIComponent(SYNO.SDS.Session.SynoToken))
            : '';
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
                            src: '/webman/3rdparty/clash-verge/index.html' + tokenQuery,
                            frameborder: '0',
                            allow: 'clipboard-read; clipboard-write',
                            style: 'width:100%; height:100%; border:none; display:block;'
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
