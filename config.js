// Rutas compartidas. En la app instalada los datos van a la carpeta del usuario (WIFILENS_DATA).
const path = require('path');
module.exports = {
  DATA_DIR: process.env.WIFILENS_DATA || path.join(__dirname, 'data'),
  // Dentro del .exe los archivos que ejecuta PowerShell deben estar fuera del paquete asar
  unpacked: p => p.replace(/app\.asar(?=[\\/])/, 'app.asar.unpacked'),
};
