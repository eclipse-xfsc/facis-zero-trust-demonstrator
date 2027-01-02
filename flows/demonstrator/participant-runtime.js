// Keep the installed node ID for upgrades. Old links must never initiate a
// Participant request. Reports belong to the Zone A operator. Scenario
// resets and revocations are handled by the dedicated runner routes.
msg.payload = {ok:false, error:{code:'INVALID_COMMAND'}};
delete msg.url;
delete msg.headers;
return msg;
