export default {
  // Tauri serves the built frontend; keep dev server on the port in tauri.conf.json.
  clearScreen: false,
  server: { port: 1420, strictPort: true },
  build: { target: "es2021", outDir: "dist", emptyOutDir: true },
};
