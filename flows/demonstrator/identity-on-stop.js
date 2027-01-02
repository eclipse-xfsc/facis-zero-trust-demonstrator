const auth = context._facisAuth;
auth?.governed?.stop?.();
auth?.reset();
context._facisAuth = null;
global.set('facisUiAuthActive',false);
