module.exports = {
  httpAdminRoot: "/dev",
  httpNodeRoot: "/dev",
  flowFile: "flows.json",
  flowFilePretty: true,
  credentialSecret: process.env.NODE_RED_CREDENTIAL_SECRET,
  uiPort: process.env.PORT || 1880,
  adminAuth: {type: "credentials", users: [{username: "admin", password: "<generated hash>", permissions: "*"}]},
  logging: {console: {level: "info", metrics: false, audit: false}},
  exportGlobalContextKeys: false,
  functionExternalModules: true,
  functionGlobalContext: {},
};
