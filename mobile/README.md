# GitShield Mobile

Expo/React Native client for the self-hosted GitShield dashboard. It loads the full `GET /api/findings` response (including `items`), supports pull-to-refresh and finding details, and sends triage updates to `POST /api/findings/{id}/triage`.

## Run locally

```sh
npm install
npm run typecheck
npm start
```

Open the project in Expo Go or a development build. No bearer token is bundled with the app. Open **Settings** in the app and enter the dashboard root URL and a viewer or analyst token. Both values are stored with Expo SecureStore; triage controls are shown only when a token is configured, and the server still enforces analyst permissions.

The default API URL is `http://127.0.0.1:8080`. Runtime settings override the build default. To change the build default, edit `expo.extra.apiBaseUrl` in `app.json`, or set `EXPO_PUBLIC_API_BASE_URL` before starting Expo (for example, `EXPO_PUBLIC_API_BASE_URL=http://192.168.1.20:8080 npm start` on macOS/Linux).

## Reach a dashboard from a device

Start the dashboard on port 8080 and bind it to an interface reachable from the device (not only loopback). Then use these URLs in mobile Settings:

| Client | Example base URL |
| --- | --- |
| Android emulator on the dashboard computer | `http://10.0.2.2:8080` |
| iOS simulator on the dashboard computer | `http://127.0.0.1:8080` |
| Physical Android/iOS device on the same network | `http://<dashboard-computer-LAN-IP>:8080`, such as `http://192.168.1.20:8080` |

`127.0.0.1` on a physical phone refers to the phone itself, not the dashboard computer. Check the host firewall and use the correct Wi-Fi/LAN interface. Local HTTP is intended for development; use HTTPS for a production native build and configure any platform-specific cleartext exception only if your deployment explicitly requires it.

SecureStore persistence is intended for Android and iOS. Expo web does not provide native SecureStore, so this client does not fall back to storing tokens in browser local storage.
