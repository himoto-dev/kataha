     1	// Copyright (c) 2016-present Mattermost, Inc. All Rights Reserved.
     2	// See LICENSE.txt for license information.
     3	
     4	import type {IpcMainEvent, Rectangle, Event, IpcMainInvokeEvent} from 'electron';
     5	import {BrowserWindow, desktopCapturer, ipcMain, systemPreferences} from 'electron';
     6	
     7	import ServerViewState from 'app/serverViewState';
     8	import {
     9	    BROWSER_HISTORY_PUSH,
    10	    CALLS_ERROR,
    11	    CALLS_JOIN_CALL,
    12	    CALLS_JOIN_REQUEST,
    13	    CALLS_JOINED_CALL,
    14	    CALLS_LEAVE_CALL,
    15	    CALLS_LINK_CLICK,
    16	    CALLS_POPOUT_FOCUS,
    17	    CALLS_WIDGET_RESIZE,
    18	    CALLS_WIDGET_SHARE_SCREEN,
    19	    CALLS_WIDGET_OPEN_THREAD,
    20	    CALLS_WIDGET_OPEN_STOP_RECORDING_MODAL,
    21	    CALLS_WIDGET_OPEN_USER_SETTINGS,
    22	    DESKTOP_SOURCES_MODAL_REQUEST,
    23	    GET_DESKTOP_SOURCES,
    24	    UPDATE_SHORTCUT_MENU,
    25	} from 'common/communication';
    26	import {Logger} from 'common/log';
    27	import {CALLS_PLUGIN_ID, MINIMUM_CALLS_WIDGET_HEIGHT, MINIMUM_CALLS_WIDGET_WIDTH} from 'common/utils/constants';
    28	import {getFormattedPathName, isCallsPopOutURL, parseURL} from 'common/utils/url';
    29	import Utils from 'common/utils/util';
    30	import performanceMonitor from 'main/performanceMonitor';
    31	import PermissionsManager from 'main/permissionsManager';
    32	import {
    33	    composeUserAgent,
    34	    getLocalPreload,
    35	    openScreensharePermissionsSettingsMacOS,
    36	    resetScreensharePermissionsMacOS,
    37	} from 'main/utils';
    38	import type {MattermostWebContentsView} from 'main/views/MattermostWebContentsView';
    39	import ViewManager from 'main/views/viewManager';
    40	import webContentsEventManager from 'main/views/webContentEvents';
    41	import MainWindow from 'main/windows/mainWindow';
    42	
    43	import type {
    44	    CallsJoinCallMessage,
    45	    CallsWidgetWindowConfig,
    46	} from 'types/calls';
    47	
    48	import ContextMenu from '../contextMenu';
    49	
    50	const log = new Logger('CallsWidgetWindow');
    51	
    52	export class CallsWidgetWindow {
    53	    private win?: BrowserWindow;
    54	    private mainView?: MattermostWebContentsView;
    55	    private options?: CallsWidgetWindowConfig;
    56	    private missingScreensharePermissions?: boolean;
    57	
    58	    private popOut?: BrowserWindow;
    59	    private boundsErr: Rectangle = {
    60	        x: 0,
    61	        y: 0,
    62	        width: 0,
    63	        height: 0,
    64	    };
    65	
    66	    constructor() {
    67	        ipcMain.on(CALLS_WIDGET_RESIZE, this.handleResize);
    68	        ipcMain.on(CALLS_WIDGET_SHARE_SCREEN, this.handleShareScreen);
    69	        ipcMain.on(CALLS_POPOUT_FOCUS, this.handlePopOutFocus);
    70	        ipcMain.handle(GET_DESKTOP_SOURCES, this.handleGetDesktopSources);
    71	        ipcMain.handle(CALLS_JOIN_CALL, this.handleCreateCallsWidgetWindow);
    72	        ipcMain.on(CALLS_LEAVE_CALL, this.handleCallsLeave);
    73	
    74	        // forwards to the main app
    75	        ipcMain.on(DESKTOP_SOURCES_MODAL_REQUEST, this.forwardToMainApp(DESKTOP_SOURCES_MODAL_REQUEST));
    76	        ipcMain.on(CALLS_ERROR, this.forwardToMainApp(CALLS_ERROR));
    77	        ipcMain.on(CALLS_LINK_CLICK, this.handleCallsLinkClick);
    78	        ipcMain.on(CALLS_JOIN_REQUEST, this.forwardToMainApp(CALLS_JOIN_REQUEST));
    79	        ipcMain.on(CALLS_WIDGET_OPEN_THREAD, this.handleCallsOpenThread);
    80	        ipcMain.on(CALLS_WIDGET_OPEN_STOP_RECORDING_MODAL, this.handleCallsOpenStopRecordingModal);
    81	        ipcMain.on(CALLS_WIDGET_OPEN_USER_SETTINGS, this.forwardToMainApp(CALLS_WIDGET_OPEN_USER_SETTINGS));
    82	    }
    83	
    84	    /**
    85	     * Getters
    86	     */
    87	
    88	    get callID() {
    89	        return this.options?.callID;
    90	    }
    91	
    92	    private get serverID() {
    93	        return this.mainView?.view.server.id;
    94	    }
    95	
    96	    public isOpen() {
    97	        return Boolean(this.win && !this.win.isDestroyed());
    98	    }
    99	
   100	    public isPopoutOpen() {
   101	        return Boolean(this.popOut && !this.popOut.isDestroyed());
   102	    }
   103	
   104	    /**
   105	     * Helper functions
   106	     */
   107	
   108	    public openDevTools = () => {
   109	        this.win?.webContents.openDevTools({mode: 'detach'});
   110	    };
   111	
   112	    public openPopoutDevTools = () => {
   113	        this.popOut?.webContents.openDevTools({mode: 'detach'});
   114	    };
   115	
   116	    getViewURL = () => {
   117	        return this.mainView?.view.server.url;
   118	    };
   119	
   120	    isCallsWidget = (webContentsId: number) => {
   121	        return webContentsId === this.win?.webContents.id || webContentsId === this.popOut?.webContents.id;
   122	    };
   123	
   124	    private getWidgetURL = () => {
   125	        if (!this.mainView) {
   126	            return undefined;
   127	        }
   128	        const u = parseURL(this.mainView.view.server.url.toString()) as URL;
   129	
   130	        u.pathname = getFormattedPathName(u.pathname);
   131	        u.pathname += `plugins/${CALLS_PLUGIN_ID}/standalone/widget.html`;
   132	
   133	        if (this.options?.callID) {
   134	            u.searchParams.append('call_id', this.options.callID);
   135	        }
   136	        if (this.options?.title) {
   137	            u.searchParams.append('title', this.options.title);
   138	        }
   139	        if (this.options?.rootID) {
   140	            u.searchParams.append('root_id', this.options.rootID);
   141	        }
   142	
   143	        return u.toString();
   144	    };
   145	
   146	    private init = (view: MattermostWebContentsView, options: CallsWidgetWindowConfig) => {
   147	        this.win = new BrowserWindow({
   148	            width: MINIMUM_CALLS_WIDGET_WIDTH,
   149	            height: MINIMUM_CALLS_WIDGET_HEIGHT,
   150	            title: 'Calls Widget',
   151	            fullscreen: false,
   152	            resizable: false,
   153	            frame: false,
   154	            transparent: true,
   155	            show: false,
   156	            alwaysOnTop: true,
   157	            hasShadow: false,
   158	            backgroundColor: '#00ffffff',
   159	            webPreferences: {
   160	                preload: getLocalPreload('externalAPI.js'),
   161	            },
   162	        });
   163	        this.mainView = view;
   164	        this.options = options;
   165	
   166	        this.win.once('ready-to-show', () => this.win?.show());
   167	        this.win.once('show', this.onShow);
   168	        this.win.on('closed', this.onClosed);
   169	
   170	        this.win.webContents.setWindowOpenHandler(this.onPopOutOpen);
   171	        this.win.webContents.on('did-create-window', this.onPopOutCreate);
   172	
   173	        // Calls widget window is not supposed to navigate anywhere else.
   174	        this.win.webContents.on('will-navigate', this.onNavigate);
   175	        this.win.webContents.on('did-start-navigation', this.onNavigate);
   176	
   177	        const widgetURL = this.getWidgetURL();
   178	        if (!widgetURL) {
   179	            return;
   180	        }
   181	        performanceMonitor.registerView('CallsWidgetWindow', this.win.webContents);
   182	        this.win?.loadURL(widgetURL, {
   183	            userAgent: composeUserAgent(),
   184	        }).catch((reason) => {
   185	            log.error(`failed to load: ${reason}`);
   186	        });
   187	    };
   188	
   189	    private close = async () => {
   190	        log.debug('close');
   191	        if (!this.win) {
   192	            return Promise.resolve();
   193	        }
   194	        if (this.win.isDestroyed()) {
   195	            return Promise.resolve();
   196	        }
   197	
   198	        return new Promise<void>((resolve) => {
   199	            if (!this.win) {
   200	                resolve();
   201	                return;
   202	            }
   203	            this.win?.on('closed', resolve);
   204	            performanceMonitor.unregisterView(this.win.webContents.id);
   205	            this.win?.close();
   206	        });
   207	    };
   208	
   209	    private setBounds(bounds: Rectangle) {
   210	        if (!this.win) {
   211	            return;
   212	        }
   213	
   214	        // NOTE: this hack is needed to fix positioning on certain systems where
   215	        // BrowserWindow.setBounds() is not consistent.
   216	        bounds.x += this.boundsErr.x;
   217	        bounds.y += this.boundsErr.y;
   218	        bounds.height += this.boundsErr.height;
   219	        bounds.width += this.boundsErr.width;
   220	
   221	        this.win.setBounds(bounds);
   222	        this.boundsErr = Utils.boundsDiff(bounds, this.win.getBounds());
   223	    }
   224	
   225	    /**
   226	     * BrowserWindow/WebContents handlers
   227	     */
   228	
   229	    private onClosed = () => {
   230	        ipcMain.emit(UPDATE_SHORTCUT_MENU);
   231	        delete this.win;
   232	        delete this.mainView;
   233	        delete this.options;
   234	    };
   235	
   236	    private onNavigate = (ev: Event, url: string) => {
   237	        if (url === this.getWidgetURL()) {
   238	            return;
   239	        }
   240	        log.warn(`prevented widget window from navigating to: ${url}`);
   241	        ev.preventDefault();
   242	    };
   243	
   244	    private setWidgetWindowStacking = ({onTop}: {onTop: boolean}) => {
   245	        log.debug('setWidgetWindowStacking', onTop);
   246	
   247	        if (!this.win) {
   248	            return;
   249	        }
   250	
   251	        if (onTop) {
   252	            this.win.setVisibleOnAllWorkspaces(true, {visibleOnFullScreen: true, skipTransformProcessType: true});
   253	            this.win.setAlwaysOnTop(true, 'screen-saver');
   254	            this.win.focus();
   255	        } else {
   256	            this.win.setAlwaysOnTop(false);
   257	            this.win.setVisibleOnAllWorkspaces(false);
   258	        }
   259	    };
   260	
   261	    private onShow = () => {
   262	        log.debug('onShow');
   263	        const mainWindow = MainWindow.get();
   264	        if (!(this.win && mainWindow)) {
   265	            return;
   266	        }
   267	
   268	        this.setWidgetWindowStacking({onTop: true});
   269	
   270	        const bounds = this.win.getBounds();
   271	        const mainBounds = mainWindow.getBounds();
   272	        const initialBounds = {
   273	            x: mainBounds.x + 12,
   274	            y: (mainBounds.y + mainBounds.height) - bounds.height - 12,
   275	            width: MINIMUM_CALLS_WIDGET_WIDTH,
   276	            height: MINIMUM_CALLS_WIDGET_HEIGHT,
   277	        };
   278	        this.win.setMenuBarVisibility(false);
   279	
   280	        if (process.env.MM_DEBUG_CALLS_WIDGET) {
   281	            this.openDevTools();
   282	        }
   283	
   284	        ipcMain.emit(UPDATE_SHORTCUT_MENU);
   285	
   286	        this.setBounds(initialBounds);
   287	    };
   288	
   289	    private onPopOutOpen = ({url}: { url: string }) => {
   290	        if (!(this.mainView && this.options)) {
   291	            return {action: 'deny' as const};
   292	        }
   293	
   294	        const parsedURL = parseURL(url);
   295	        if (!parsedURL) {
   296	            return {action: 'deny' as const};
   297	        }
   298	        if (isCallsPopOutURL(this.mainView?.view.server.url, parsedURL, this.options?.callID)) {
   299	            return {
   300	                action: 'allow' as const,
   301	                overrideBrowserWindowOptions: {
   302	                    autoHideMenuBar: true,
   303	                    webPreferences: {
   304	                        preload: getLocalPreload('externalAPI.js'),
   305	                    },
   306	                },
   307	            };
   308	        }
   309	
   310	        log.warn(`onPopOutOpen: prevented window open to ${url}`);
   311	        return {action: 'deny' as const};
   312	    };
   313	
   314	    private onPopOutCreate = (win: BrowserWindow) => {
   315	        this.popOut = win;
   316	
   317	        this.setWidgetWindowStacking({onTop: false});
   318	
   319	        // Let the webContentsEventManager handle links that try to open a new window.
   320	        webContentsEventManager.addWebContentsEventListeners(this.popOut.webContents);
   321	
   322	        // Need to capture and handle redirects for security.
   323	        this.popOut.webContents.on('will-redirect', (event: Event) => {
   324	            // There's no reason we would allow a redirect from the call's popout. Eventually we may, so revise then.
   325	            // Note for the future: the code from https://github.com/mattermost/desktop/pull/2580 will not work for us.
   326	            event.preventDefault();
   327	        });
   328	
   329	        const contextMenu = new ContextMenu({}, this.popOut);
   330	        contextMenu.reload();
   331	
   332	        // Update menu to show the developer tools option for this window.
   333	        ipcMain.emit(UPDATE_SHORTCUT_MENU);
   334	
   335	        this.popOut.on('closed', () => {
   336	            ipcMain.emit(UPDATE_SHORTCUT_MENU);
   337	            delete this.popOut;
   338	            contextMenu.dispose();
   339	            this.setWidgetWindowStacking({onTop: true});
   340	        });
   341	
   342	        // Set the userAgent so that the widget's popout is considered a desktop window in the webapp code.
   343	        // 'did-frame-finish-load' is the earliest moment that allows us to call loadURL without throwing an error.
   344	        // https://mattermost.atlassian.net/browse/MM-52756 is the proper fix for this.
   345	        this.popOut.webContents.once('did-frame-finish-load', async () => {
   346	            const url = this.popOut?.webContents.getURL() || '';
   347	            if (!url) {
   348	                return;
   349	            }
   350	
   351	            try {
   352	                await this.popOut?.loadURL(url, {
   353	                    userAgent: composeUserAgent(),
   354	                });
   355	            } catch (e) {
   356	                log.error('did-frame-finish-load, failed to reload with correct userAgent', e);
   357	            }
   358	        });
   359	    };
   360	
   361	    /************************
   362	     * IPC HANDLERS
   363	     ************************/
   364	
   365	    private handleResize = (ev: IpcMainEvent, width: number, height: number) => {
   366	        log.debug('handleResize', width, height);
   367	
   368	        if (!this.win) {
   369	            return;
   370	        }
   371	
   372	        if (!this.isCallsWidget(ev.sender.id)) {
   373	            log.debug('handleResize', 'Disallowed calls event');
   374	            return;
   375	        }
   376	
   377	        const zoomFactor = this.win.webContents.getZoomFactor();
   378	        const currBounds = this.win.getBounds();
   379	        const newBounds = {
   380	            x: currBounds.x,
   381	            y: currBounds.y - (Math.ceil(height * zoomFactor) - currBounds.height),
   382	            width: Math.ceil(width * zoomFactor),
   383	            height: Math.ceil(height * zoomFactor),
   384	        };
   385	
   386	        this.setBounds(newBounds);
   387	    };
   388	
   389	    private handleShareScreen = (ev: IpcMainEvent, sourceID: string, withAudio: boolean) => {
   390	        log.debug('handleShareScreen', {sourceID, withAudio});
   391	
   392	        if (this.mainView?.webContentsId !== ev.sender.id) {
   393	            log.debug('handleShareScreen', 'blocked on wrong webContentsId');
   394	            return;
   395	        }
   396	
   397	        this.win?.webContents.send(CALLS_WIDGET_SHARE_SCREEN, sourceID, withAudio);
   398	    };
   399	
   400	    private handlePopOutFocus = () => {
   401	        if (!this.popOut) {
   402	            return;
   403	        }
   404	        if (this.popOut.isMinimized()) {
   405	            this.popOut.restore();
   406	        }
   407	        this.popOut.focus();
   408	    };
   409	
   410	    private handleGetDesktopSources = async (event: IpcMainInvokeEvent, opts: Electron.SourcesOptions) => {
   411	        log.debug('handleGetDesktopSources', opts);
   412	
   413	        // For Calls we make an extra check to ensure the event is coming from the expected window (main view).
   414	        // Otherwise we want to allow for other plugins to ask for screen sharing sources.
   415	        if (this.mainView && event.sender.id !== this.mainView.webContentsId) {
   416	            throw new Error('handleGetDesktopSources: blocked on wrong webContentsId');
   417	        }
   418	
   419	        const view = ViewManager.getViewByWebContentsId(event.sender.id);
   420	        if (!view) {
   421	            throw new Error('handleGetDesktopSources: view not found');
   422	        }
   423	
   424	        if (process.platform === 'darwin' && systemPreferences.getMediaAccessStatus('screen') === 'denied') {
   425	            try {
   426	                // If permissions are missing we reset them so that the system
   427	                // prompt can be showed.
   428	                await resetScreensharePermissionsMacOS();
   429	
   430	                // We only open the system settings if permissions were already missing since
   431	                // on the first attempt to get the sources the OS will correctly show a prompt.
   432	                if (this.missingScreensharePermissions) {
   433	                    await openScreensharePermissionsSettingsMacOS();
   434	                }
   435	                this.missingScreensharePermissions = true;
   436	            } catch (err) {
   437	                log.error('failed to reset screen sharing permissions', err);
   438	            }
   439	        }
   440	
   441	        if (!await PermissionsManager.doPermissionRequest(view.webContentsId, 'screenShare', {requestingUrl: view.view.server.url.toString(), isMainFrame: false})) {
   442	            throw new Error('permissions denied');
   443	        }
   444	
   445	        const screenPermissionsErrArgs = ['screen-permissions', this.callID];
   446	
   447	        return desktopCapturer.getSources(opts).then((sources) => {
   448	            let hasScreenPermissions = true;
   449	            if (systemPreferences.getMediaAccessStatus) {
   450	                const screenPermissions = systemPreferences.getMediaAccessStatus('screen');
   451	                log.debug('screenPermissions', screenPermissions);
   452	                if (screenPermissions === 'denied') {
   453	                    log.info('no screen sharing permissions');
   454	                    hasScreenPermissions = false;
   455	                }
   456	            }
   457	
   458	            if (!hasScreenPermissions || !sources.length) {
   459	                throw new Error('handleGetDesktopSources: permissions denied');
   460	            }
   461	
   462	            const message = sources.map((source) => {
   463	                return {
   464	                    id: source.id,
   465	                    name: source.name,
   466	                    thumbnailURL: source.thumbnail.toDataURL(),
   467	                };
   468	            });
   469	
   470	            return message;
   471	        }).catch((err) => {
   472	            // Only send calls error if this window has been initialized (i.e. we are in a call).
   473	            // The rest of the logic is shared so that other plugins can request screen sources.
   474	            if (this.callID) {
   475	                view.sendToRenderer(CALLS_ERROR, ...screenPermissionsErrArgs);
   476	                this.win?.webContents.send(CALLS_ERROR, ...screenPermissionsErrArgs);
   477	            }
   478	
   479	            throw new Error(`handleGetDesktopSources: desktopCapturer.getSources failed: ${err}`);
   480	        });
   481	    };
   482	
   483	    private handleCreateCallsWidgetWindow = async (event: IpcMainInvokeEvent, msg: CallsJoinCallMessage) => {
   484	        log.debug('createCallsWidgetWindow');
   485	
   486	        // trying to join again the call we are already in should not be allowed.
   487	        if (this.options?.callID === msg.callID) {
   488	            return Promise.resolve();
   489	        }
   490	
   491	        // to switch from one call to another we need to wait for the existing
   492	        // window to be fully closed.
   493	        await this.close();
   494	
   495	        const currentView = ViewManager.getViewByWebContentsId(event.sender.id);
   496	        if (!currentView) {
   497	            log.error('unable to create calls widget window: currentView is missing');
   498	            return Promise.resolve();
   499	        }
   500	
   501	        const promise = new Promise((resolve) => {
   502	            const connected = (ev: IpcMainEvent, incomingCallId: string, incomingSessionId: string) => {
   503	                log.debug('onJoinedCall', incomingCallId);
   504	
   505	                if (!this.isCallsWidget(ev.sender.id)) {
   506	                    log.debug('onJoinedCall', 'blocked on wrong webContentsId');
   507	                    return;
   508	                }
   509	
   510	                if (msg.callID !== incomingCallId) {
   511	                    log.debug('onJoinedCall', 'blocked on wrong callId');
   512	                    return;
   513	                }
   514	
   515	                ipcMain.off(CALLS_JOINED_CALL, connected);
   516	                resolve({callID: msg.callID, sessionID: incomingSessionId});
   517	            };
   518	            ipcMain.on(CALLS_JOINED_CALL, connected);
   519	        });
   520	
   521	        this.init(currentView, {
   522	            callID: msg.callID,
   523	            title: msg.title,
   524	            rootID: msg.rootID,
   525	            channelURL: msg.channelURL,
   526	        });
   527	
   528	        return promise;
   529	    };
   530	
   531	    private handleCallsLeave = () => {
   532	        log.debug('handleCallsLeave');
   533	
   534	        this.close();
   535	    };
   536	
   537	    private focusChannelView() {
   538	        if (!this.serverID || !this.mainView) {
   539	            return;
   540	        }
   541	
   542	        ServerViewState.switchServer(this.serverID);
   543	        MainWindow.get()?.focus();
   544	        ViewManager.showById(this.mainView.id);
   545	    }
   546	
   547	    private forwardToMainApp = (channel: string) => {
   548	        return (event: IpcMainEvent, ...args: any) => {
   549	            log.debug('forwardToMainApp', channel, ...args);
   550	
   551	            if (!this.isCallsWidget(event.sender.id)) {
   552	                return;
   553	            }
   554	
   555	            if (!this.serverID) {
   556	                return;
   557	            }
   558	
   559	            this.focusChannelView();
   560	            this.mainView?.sendToRenderer(channel, ...args);
   561	        };
   562	    };
   563	
   564	    private handleCallsOpenThread = (event: IpcMainEvent, threadID: string) => {
   565	        this.forwardToMainApp(CALLS_WIDGET_OPEN_THREAD)(event, threadID);
   566	    };
   567	
   568	    private handleCallsOpenStopRecordingModal = (event: IpcMainEvent, channelID: string) => {
   569	        this.forwardToMainApp(CALLS_WIDGET_OPEN_STOP_RECORDING_MODAL)(event, channelID);
   570	    };
   571	
   572	    private handleCallsLinkClick = (event: IpcMainEvent, url: string) => {
   573	        log.debug('handleCallsLinkClick', url);
   574	
   575	        if (!this.isCallsWidget(event.sender.id)) {
   576	            return;
   577	        }
   578	
   579	        if (!this.serverID) {
   580	            return;
   581	        }
   582	
   583	        const parsedURL = parseURL(url);
   584	        if (parsedURL) {
   585	            ViewManager.handleDeepLink(parsedURL);
   586	            return;
   587	        }
   588	
   589	        // If parsing above fails it means it's a relative path (e.g.
   590	        // pointing to a channel).
   591	
   592	        this.focusChannelView();
   593	        this.mainView?.sendToRenderer(BROWSER_HISTORY_PUSH, url);
   594	    };
   595	}
   596	
   597	const callsWidgetWindow = new CallsWidgetWindow();
   598	export default callsWidgetWindow;
