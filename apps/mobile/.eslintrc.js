module.exports = {
  root: true,
  extends: '@react-native',
  overrides: [
    {
      files: ['tests/security/*.cjs'],
      env: { node: true },
      parserOptions: { ecmaVersion: 2022 },
    },
  ],
};
