
const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('authManager', {
  tokenRequest: () => ipcRenderer.invoke('token-request'),
  addTeam: (d) => ipcRenderer.invoke('server-added', d),
  deleteTeam: () => ipcRenderer.invoke('server-deleted'),
});

// mirrors externalAPI.ts:251-... legacy message bridge, incl. its origin guard
window.addEventListener('message', ({origin, data = {}} = {}) => {
  const {type, message = {}} = data;
  if (origin !== window.location.origin) { return; }
  switch (type) {
    case 'update-teams': {
      const teams = message.teams.reduce((acc, item, idx) => {
        acc.push({ name: item.display_name, url: item.url, order: idx,
                   tabs: [{name: 'TAB_MESSAGING', order: 0, isOpen: true}], teamInfo: item });
        return acc;
      }, []);
      ipcRenderer.send('update-teams', teams);
      break;
    }
    case 'reset-teams': {
      ipcRenderer.send('update-teams', [{ name: '.', url: 'https://kchat.infomaniak.com', order: 0,
        tabs: [{name: 'TAB_MESSAGING', order: 0, isOpen: true}] }]);
      break;
    }
    default: break;
  }
});
