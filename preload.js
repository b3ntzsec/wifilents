// Puente seguro entre la interfaz y la app de escritorio.
const { contextBridge, ipcRenderer } = require('electron');
contextBridge.exposeInMainWorld('wifilens', {
  exportPdf: () => ipcRenderer.invoke('export-pdf'),
});
