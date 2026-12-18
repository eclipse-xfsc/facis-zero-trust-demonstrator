const viewer = msg.req?.facis;
if (msg.type !== 'security-feed-status' || viewer?.scope !== 'oidc-review' ||
    !['ztd-operator','ztd-observer'].includes(viewer.role)) {
  msg.payload = {ok:false,error:{code:'UI-NOT-AUTHORISED'}};
} else {
  const feed = context._facisSecurityFeed?.status(msg.data?.runId) ||
    {available:false,reasonCode:'FEED_UNCONFIGURED'};
  msg.payload = {ok:true,data:{feed}};
}
return msg;
