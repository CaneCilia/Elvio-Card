const path = require('node:path');
const { getDefaultConfig } = require('expo/metro-config');

const config = getDefaultConfig(__dirname);
const screens = path.resolve(__dirname, '../mobile/src');
config.watchFolders.push(screens, path.resolve(__dirname, '../../shared/preview'));

// Resolve shared screens against Expo's packages even with both installs present.
const resolve = config.resolver.resolveRequest;
config.resolver.resolveRequest = (context, name, platform) => {
  if (context.originModulePath.startsWith(screens + path.sep) && !name.startsWith('.')) {
    context = { ...context, originModulePath: path.join(__dirname, 'index.js') };
  }
  return (resolve ?? context.resolveRequest)(context, name, platform);
};

module.exports = config;
