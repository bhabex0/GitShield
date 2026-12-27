const app = require('./app.json');

module.exports = {
  ...app,
  expo: {
    ...app.expo,
    extra: {
      ...app.expo.extra,
      apiBaseUrl: process.env.EXPO_PUBLIC_API_BASE_URL || app.expo.extra.apiBaseUrl,
    },
  },
};
