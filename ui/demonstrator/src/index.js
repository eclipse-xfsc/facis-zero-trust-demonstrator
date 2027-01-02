(() => {
  // Keep identity and Journey routes beneath the reverse-proxy UI mount.
  const facisMount = window.location.pathname.match(/^(.*)\/facis-demo(?:\/|$)/);
  const facisRoute = (path) => (facisMount ? facisMount[1] : "") + path;

  var __create = Object.create;
  var __defProp = Object.defineProperty;
  var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
  var __getOwnPropNames = Object.getOwnPropertyNames;
  var __getProtoOf = Object.getPrototypeOf;
  var __hasOwnProp = Object.prototype.hasOwnProperty;
  var __esm = (fn, res, err) => function __init() {
    if (err) throw err[0];
    try {
      return fn && (res = (0, fn[__getOwnPropNames(fn)[0]])(fn = 0)), res;
    } catch (e) {
      throw err = [e], e;
    }
  };
  var __commonJS = (cb, mod) => function __require() {
    try {
      return mod || (0, cb[__getOwnPropNames(cb)[0]])((mod = { exports: {} }).exports, mod), mod.exports;
    } catch (e) {
      throw mod = 0, e;
    }
  };
  var __copyProps = (to, from, except, desc) => {
    if (from && typeof from === "object" || typeof from === "function") {
      for (let key of __getOwnPropNames(from))
        if (!__hasOwnProp.call(to, key) && key !== except)
          __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
    }
    return to;
  };
  var __toESM = (mod, isNodeMode, target) => (target = mod != null ? __create(__getProtoOf(mod)) : {}, __copyProps(
    // If the importer is in node compatibility mode or this is not an ESM
    // file that has been converted to a CommonJS file using a Babel-
    // compatible transform (i.e. "__esModule" has not been set), then set
    // "default" to the CommonJS "module.exports" for node compatibility.
    isNodeMode || !mod || !mod.__esModule ? __defProp(target, "default", { value: mod, enumerable: true }) : target,
    mod
  ));

  // src/vendor/vue.js
  var Vue, createApp, reactive, computed, ref, watch, defineComponent, onMounted, onBeforeUnmount, onUnmounted, nextTick, h;
  var init_vue = __esm({
    "src/vendor/vue.js"() {
      Vue = window.Vue;
      if (!Vue) {
        throw new Error("[vendor/vue] window.Vue not found; load ./vendor/vue.global.js (copied by build.js from the vue package) before index.js");
      }
      ({
        createApp,
        reactive,
        computed,
        ref,
        watch,
        defineComponent,
        onMounted,
        onBeforeUnmount,
        onUnmounted,
        nextTick,
        h
      } = Vue);
    }
  });

  // src/services/identity.service.js
  function publish(value) {
    identity = value;
    for (const listener of listeners) listener(value);
  }
  function onIdentity(listener) {
    listeners.add(listener);
    listener(identity);
    return () => listeners.delete(listener);
  }
  async function refreshIdentity() {
    if (!identityEnabled) return identity;
    const epoch = identityEpoch;
    try {
      const res = await fetch(facisRoute("/ztd/api/session"), { credentials: "same-origin", cache: "no-store", redirect: "error", signal: AbortSignal.timeout(1e4) });
      const result = await res.json();
      if (epoch !== identityEpoch) return identity;
      if (!res.ok) {
        publish({ mode: "oidc", state: result.state || (res.status === 401 ? "logged out" : "unavailable"), canOperate: false });
        return identity;
      }
      if (result.mode !== "oidc" || !["authenticated", "denied"].includes(result.state) || typeof result.csrf !== "string") throw fail("IDENTITY_INVALID_RESPONSE");
      publish(result);
      return identity;
    } catch {
      if (epoch === identityEpoch) publish({ mode: "oidc", state: "unavailable", canOperate: false });
      return identity;
    }
  }
  async function identityCommand(type, data = {}) {
    var _a3, _b;
    if (identity.state !== "authenticated") throw fail(identity.state === "expired" ? "EXPIRED" : "LOGGED_OUT");
    const hook = ["reset","revoke","tamper"].find(name => type === "scenario-" + name);
    const timeout = hook ? 420e3 : type === "security-feed-status" ? 4000 : 35e3;
    const res = await fetch(facisRoute(hook ? "/ztd/scenario/" + hook : "/ztd/api/journey"), { method: "POST", credentials: "same-origin", cache: "no-store", redirect: "error", signal: AbortSignal.timeout(timeout), headers: { "Content-Type": "application/json", "X-FACIS-CSRF": identity.csrf }, body: JSON.stringify(hook ? data : { type, data }) });
    const text = await res.text();
    if (text.length > 131072) throw fail("IDENTITY_INVALID_RESPONSE");
    let body;
    try {
      body = JSON.parse(text);
    } catch {
      throw fail("IDENTITY_INVALID_RESPONSE");
    }
    if (!res.ok || body.ok !== true) {
      const code = ((_a3 = body.error) == null ? void 0 : _a3.code) || "MODULE_OPERATION_FAILED";
      if (res.status === 401) publish({ mode: "oidc", state: body.state || "expired", canOperate: false });
      const error = fail(code, body.state || ((_b = body.error) == null ? void 0 : _b.detail));
      error.fields = body.error?.fields || {};
      error.train = body.data?.train;
      error.scenario = body.data?.scenario;
      if (type.startsWith("config-") && body.data?.progress === "rejected") error.change = body.data;
      error.attemptId = body.error?.attemptId;
      error.httpStatus = res.status;
      throw error;
    }
    return body.data;
  }
  async function passwordLogin(username, password) {
    var _a3;
    if (!identityEnabled || !passwordLoginMode) throw fail("PASSWORD_LOGIN_NOT_ENABLED");
    const epoch = ++identityEpoch;
    const res = await fetch(facisRoute("/ztd/api/login"), { method: "POST", credentials: "same-origin", cache: "no-store", redirect: "error", signal: AbortSignal.timeout(25e3), headers: { "Content-Type": "application/json" }, body: JSON.stringify({ username, password }) });
    let result;
    try {
      result = await res.json();
    } catch {
      throw fail("LOGIN_SERVICE_UNAVAILABLE");
    }
    if (!res.ok || result.ok !== true) throw fail(((_a3 = result.error) == null ? void 0 : _a3.code) || "LOGIN_REJECTED");
    if (result.mode !== "oidc" || !["authenticated", "denied"].includes(result.state) || typeof result.csrf !== "string") throw fail("INVALID_LOGIN_RESPONSE");
    if (epoch !== identityEpoch) throw fail("STALE_LOGIN");
    publish(result);
    return result;
  }
  function login() {
    window.location.assign(facisRoute("/ztd/oidc/login"));
  }
  async function logout() {
    var _a3;
    identityEpoch++;
    if (passwordLoginMode) {
      const res = await fetch(facisRoute("/ztd/oidc/logout"), { method: "POST", credentials: "same-origin", cache: "no-store", redirect: "error", signal: AbortSignal.timeout(15e3), headers: { "Content-Type": "application/json", "X-FACIS-CSRF": identity.csrf }, body: "{}" });
      const result = await res.json();
      if (result.state === "logged out") publish({ mode: "oidc", state: "logged out", canOperate: false });
      if (!res.ok || result.ok !== true) throw fail(((_a3 = result.error) == null ? void 0 : _a3.code) || "LOGOUT_FAILED");
      return;
    }
    const form = document.createElement("form");
    form.method = "POST";
    form.action = facisRoute("/ztd/oidc/logout");
    const field = document.createElement("input");
    field.type = "hidden";
    field.name = "csrf";
    field.value = identity.csrf;
    form.appendChild(field);
    document.body.appendChild(form);
    form.submit();
  }
  var _a, identityEnabled, _a2, passwordLoginMode, identity, listeners, identityEpoch, fail;
  var init_identity_service = __esm({
    "src/services/identity.service.js"() {
      identityEnabled = ((_a = document.querySelector('meta[name="facis-auth-mode"]')) == null ? void 0 : _a.content) === "oidc";
      passwordLoginMode = ((_a2 = document.querySelector('meta[name="facis-login-mode"]')) == null ? void 0 : _a2.content) === "password";
      identity = { mode: identityEnabled ? "oidc" : "fixture", state: identityEnabled ? "connecting" : "fixture", canOperate: !identityEnabled };
      listeners = /* @__PURE__ */ new Set();
      identityEpoch = 0;
      fail = (code, detail) => Object.assign(new Error(code), { code, detail });
    }
  });

  // src/services/uibuilder.service.js
  function state(value) {
    for (const fn of states) {
      try {
        fn(value);
      } catch {
      }
    }
  }
  function receive(msg) {
    var _a3, _b;
    const message = msg && msg.payload;
    if (!message || message.kind !== "response") return;
    const p = pending.get(message.requestId);
    if (!p) return;
    pending.delete(message.requestId);
    clearTimeout(p.timer);
    if (message.ok === true) p.resolve(message.data);
    else p.reject(fail2(((_a3 = message.error) == null ? void 0 : _a3.code) || "MODULE_OPERATION_FAILED", (_b = message.error) == null ? void 0 : _b.detail));
  }
  async function connect() {
    if (!window.uibuilder) throw fail2("MODULE_CLIENT_UNAVAILABLE");
    if (!bound) {
      bound = true;
      uibuilder.onChange("msg", receive);
      uibuilder.onChange("ioConnected", (value) => {
        state(value ? "connected" : "disconnected");
        if (!value) {
          for (const p of pending.values()) {
            clearTimeout(p.timer);
            p.reject(fail2("MODULE_CONNECTION_LOST"));
          }
          pending.clear();
        }
      });
    }
    if (uibuilder.get("ioConnected")) {
      state("connected");
      return;
    }
    state("connecting");
    await new Promise((resolve, reject) => {
      const start = Date.now();
      const timer = setInterval(() => {
        if (uibuilder.get("ioConnected")) {
          clearInterval(timer);
          state("connected");
          resolve();
        } else if (Date.now() - start > 15e3) {
          clearInterval(timer);
          state("unavailable");
          reject(fail2("MODULE_CONNECTION_FAILED"));
        }
      }, 100);
    });
  }
  async function send({ route, type, data = {} }) {
    await connect();
    if (!uibuilder.get("ioConnected")) throw fail2("MODULE_CONNECTION_LOST");
    if (pending.size >= 32) throw fail2("MODULE_BUSY");
    const requestId = crypto.randomUUID();
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pending.delete(requestId);
        reject(fail2("MODULE_TIMEOUT"));
      }, 35e3);
      pending.set(requestId, { resolve, reject, timer });
      uibuilder.send({ payload: { route, type, data, requestId } });
    });
  }
  function onConnection(fn) {
    states.add(fn);
    return () => states.delete(fn);
  }
  function retryConnection() {
    return connect();
  }
  var pending, states, bound, fail2;
  var init_uibuilder_service = __esm({
    "src/services/uibuilder.service.js"() {
      pending = /* @__PURE__ */ new Map();
      states = /* @__PURE__ */ new Set();
      bound = false;
      fail2 = (code, detail) => Object.assign(new Error(code), { code, detail });
    }
  });

  // src/app/registry.js
  function registerComponent(descriptor) {
    if (!(descriptor == null ? void 0 : descriptor.tag) || !(descriptor == null ? void 0 : descriptor.component)) {
      throw new Error("[registry] registerComponent requires { tag, component }");
    }
    if (components.some((entry) => entry.tag === descriptor.tag)) return;
    components.push({ enabled: true, ...descriptor });
  }
  function getComponents() {
    return components.filter((entry) => entry.enabled !== false);
  }
  function registerModule(descriptor) {
    if (!(descriptor == null ? void 0 : descriptor.name) || !(descriptor == null ? void 0 : descriptor.route)) {
      throw new Error("[registry] registerModule requires { name, route }");
    }
    modules.set(descriptor.name, {
      reads: [],
      actions: [],
      ...descriptor
    });
  }
  function callModule(name, type, data = {}) {
    const module = modules.get(name);
    if (!module) throw new Error(`[registry] Unknown module: ${name}`);
    const allowed = [...module.reads, ...module.actions];
    if (!allowed.includes(type)) throw new Error(`[registry] Unsupported operation: ${name}.${type}`);
    if (identityEnabled) {
      if (name !== "journey") return Promise.reject(Object.assign(new Error("UNSUPPORTED_AUTH_MODULE"), { code: "UNSUPPORTED_AUTH_MODULE" }));
      return identityCommand(type, data);
    }
    return send({ route: module.route, type, data });
  }
  function onModuleConnection(listener) {
    if (identityEnabled) {
      listener("connected");
      return () => {
      };
    }
    return onConnection(listener);
  }
  function retryModuleConnection() {
    if (identityEnabled) return Promise.resolve();
    return retryConnection();
  }
  var components, modules;
  var init_registry = __esm({
    "src/app/registry.js"() {
      init_identity_service();
      init_uibuilder_service();
      components = [];
      modules = /* @__PURE__ */ new Map();
    }
  });

  // src/components/welcome-card.js
  var require_welcome_card = __commonJS({
    "src/components/welcome-card.js"() {
      init_identity_service();
      init_vue();
      init_registry();
      var ShellIcon = defineComponent({
        props: { name: { type: String, required: true } },
        template: `<svg class="ui-icon" aria-hidden="true"><use :href="'#icon-' + name" /></svg>`
      });
      registerModule({
        name: "journey",
        route: "journey",
        reads: ["status"],
        actions: ["start", "next", "reset"]
      });
      var scenarioCatalog = [
        { id: "atlas-successful-call", label: "Successful call" },
        { id: "atlas-revoked-credential", label: "Revoked credential" },
        { id: "atlas-wrong-scope", label: "Wrong scope" }
      ];
      var serviceScenarioCatalog = [
        { id: "success", label: "Service success" },
        { id: "denied", label: "Service denied" },
        { id: "unavailable", label: "Resource unavailable" },
        { id: "error", label: "Service error" },
        { id: "slow", label: "Slow response" }
      ];
      var RESYNC_CODES = /* @__PURE__ */ new Set(["STALE_RUN", "DUPLICATE_COMMAND", "RUN_IN_PROGRESS", "NO_ACTIVE_RUN", "INVALID_TRANSITION"]);
      var TRANSPORT_CODES = /* @__PURE__ */ new Set(["MODULE_CONNECTION_LOST", "MODULE_CONNECTION_FAILED", "MODULE_TIMEOUT", "MODULE_CLIENT_UNAVAILABLE", "MODULE_RUNTIME_BRIDGE_MISSING", "MODULE_CLIENT_CLOSED"]);
      var WelcomeCard = defineComponent({
        name: "FacisZeroTrustDemo",
        components: { ShellIcon },
        data: () => ({
          identityMode: identityEnabled,
          passwordMode: passwordLoginMode,
          loginUsername: "",
          loginPassword: "",
          loginBusy: false,
          loginError: "",
          loginFormOpen: true,
          identity: { state: identityEnabled ? "connecting" : "fixture", canOperate: !identityEnabled },
          identityPoll: null,
          identityPollBusy: false,
          identityPollDisposed: false,
          identityRetryDelay: 2000,
          stopIdentityObserver: null,
          securityFeed: null, feedStatus: "Waiting for feed", feedTimer: null,
          feedDeadline: null, feedEpoch: 0, feedBusy: false,
          feedRunInput: "", feedRunOverride: "", feedRunError: "", feedChoices: [],
          scenarioOptions: scenarioCatalog,
          serviceScenarioOptions: serviceScenarioCatalog,
          activeView: "journey",
          flowAvailable: false,
          epoch: 0,
          lastSyncedAt: "",
          selectedScenarioId: "atlas-successful-call",
          selectedVariant: "rule-deny",
          atlasCatalog: [],
          scenarioHookBusy: false, scenarioHookResult: null, pendingHook: "",
          scenarioEvidenceId: "", scenarioEvidence: null, scenarioEvidenceError: "",
          selectedServiceScenario: "success",
          adapterMode: "fixture",
          transport: "fixture",
          pendingPoll: null,
          runState: null,
          connectionState: "connecting",
          loading: false,
          errorMessage: "",
          showSampleMetadata: true,
          draftConfig: { kind: "trust-zone", target: "zone-a", bundle: "", revision: "", digest: "", adapter: "mock", endpoint: "resource-a", backend: "participant-a", mode: "mutual", uri: "" },
          trainReadiness: null,
          trainSaved: null,
          trainCredential: null,
          trainStale: false,
          trainLoading: false,
          trainStatusError: "",
          draftPreview: null, previewEpoch: 0, sessionEpoch: 0,
          configBusy: false, configRecord: null, configLookup: "", configConfirm: "",
          configNotice: "", configStatusStale: false,
          configErrors: {},
          configError: "",
          stopConnectionObserver: null
        }),
        computed: {
          canOperate() {
            return !this.identityMode || this.identity.canOperate === true;
          },
          // The flow names the roles the deployment approved a real service for; it decides again on
          // every change, so this only spares an operator a refused draft.
          realApproved() {
            const roles = this.identityMode && this.isAuthenticated ? this.identity.approvedRealRoles : null;
            return this.draftConfig.kind === "mock-replacement" && Array.isArray(roles) && roles.includes(this.draftConfig.target);
          },
          isAuthenticated() {
            return !this.identityMode || this.identity.state === "authenticated";
          },
          governedConfig() {
            return this.identityMode && this.isAuthenticated && this.identity.governedConfigEnabled === true;
          },
          configProgress() {
            const labels = {
              "submission-unknown": "Submission unconfirmed. Keep the change ID and check status before trying again.",
              review: "Awaiting review. The change has not been published.",
              merged: "Merged. Publication is pending.",
              published: "Published. Waiting for the service to confirm its state.",
              verified: "Published and confirmed by service read-back.",
              rejected: "Rejected. Check the reason before revising the draft.",
              "read-back-mismatch": "The service state differs from the published change.",
              "rolled-back": "Rolled back."
            };
            const record = this.configRecord;
            if (this.configStatusStale) return "Last known change. Check status for a current result.";
            if (record?.progress === "verified" && record.readBack?.matched !== true) return "Read-back unconfirmed.";
            return labels[record?.progress] || "Change status unavailable.";
          },
          canRevert() {
            return this.governedConfig && this.canOperate && !this.configBusy && !this.configStatusStale &&
              this.configRecord?.progress === "verified" && this.configRecord.readBack?.matched === true &&
              this.configLookup.trim() === this.configRecord.change.change_id;
          },
          hasScenarioControls() {
            return this.identity.scenarioFixtures === true || this.identity.scenarioLive === true;
          },
          liveReady() {
            return this.identity.scenarioLive === true && this.identity.scenarioState === "idle" &&
              !this.identity.scenarioLocked && !this.identity.scenarioResetRequired && !this.identity.scenarioRecoveryRequired;
          },
          scenarioBusy() {
            return this.scenarioHookBusy || this.loading ||
              ["busy","running","publication"].includes(this.identity.scenarioState) && this.identity.scenarioLive === true;
          },
          scenarioMessage() {
            if (this.identity.scenarioRecoveryRequired) return "Recovery required. Reset the scenario to restore the baseline before continuing.";
            if (this.identity.scenarioState === "revoked" && this.identity.scenarioLive) {
              const review = this.identity.scenarioAcquireRoute === true ?
                "Check the acquire-route refusal and its cause in hook evidence." :
                "Check the revocation status read-back in hook evidence.";
              return "Revocation prepared. " + review + " Reset before the Zone A operator repeats report-read. Verify all recovery steps first.";
            }
            if (this.identity.scenarioResetRequired) return "Reset the shared scenario before the next request.";
            if (this.scenarioBusy) return "A shared operation is in progress. Wait for the result.";
            if (this.liveReady) return "Before revocation, confirm the first report-read request ID with the Zone A operator. After verified restore, record the new request ID separately.";
            return "Check the latest scenario state before continuing.";
          },
          journeySource() {
            if (this.identity.scenarioMode === "unavailable") return "Scenario service unavailable";
            if (this.isUnavailable) return "No current flow evidence";
            if (this.identity.scenarioLive) return "Scenario runner";
            if (this.adapterMode === "token") return "Participant token path";
            return this.isHttpSampleMode ? "Fixture checks with sample service" : "Fixture checks";
          },
          journeyObservation() {
            if (this.isUnavailable) return "The flow is unavailable. Previous observations may be out of date.";
            if (this.identity.scenarioLive) return "ORCE shows runner evidence. The Zone A operator runs report-read separately.";
            if (!this.isStarted) return "No run selected.";
            if (this.isServicePending) return "Waiting for the Participant response.";
            if (this.isComplete) return (this.scenario.reasonCode || "No reason code returned") + " · " +
              (this.scenario.reason || "No reason supplied.");
            return [this.currentCheck?.source, this.currentCheck?.name, this.currentCheck?.status].filter(Boolean).join(" · ") || "No check observed.";
          },
          selectedSpec() {
            return this.atlasCatalog.find((s) => s.id === this.selectedScenarioId);
          },
          profile() {
            var _a3, _b;
            return ((_a3 = this.runState) == null ? void 0 : _a3.profile) || (this.selectedScenarioId === "atlas-wrong-scope" && this.selectedVariant === "presentation-required" ? "participant-unpresented" : ((_b = this.selectedSpec) == null ? void 0 : _b.profile) || "Awaiting fixture catalogue");
          },
          steps() {
            var _a3, _b;
            return (((_a3 = this.runState) == null ? void 0 : _a3.checks) || ((_b = this.selectedSpec) == null ? void 0 : _b.steps) || []).map((step, index) => [String(index + 1).padStart(2, "0"), step.name, step.detail]);
          },
          currentCheck() {
            var _a3, _b;
            return (_b = (_a3 = this.runState) == null ? void 0 : _a3.checks) == null ? void 0 : _b[this.activeStep - 1];
          },
          activeStep() {
            var _a3;
            return ((_a3 = this.runState) == null ? void 0 : _a3.activeStep) || 0;
          },
          scenario() {
            var _a3;
            if (this.runState) return { ...this.runState, checks: this.runState.policyChecks || [] };
            const option = this.scenarioOptions.find((entry) => entry.id === this.selectedScenarioId) || this.scenarioOptions[0];
            return {
              ...option,
              summary: ((_a3 = this.selectedSpec) == null ? void 0 : _a3.summary) || "Flow-owned fixture scenario. Run the journey to retrieve its evidence.",
              tone: "neutral",
              outcome: "Decision pending",
              reason: "Not evaluated",
              credential: { type: "Not evaluated", issuer: "\u2014", validity: "\u2014", status: "Not evaluated" },
              trust: { zone: "Not evaluated", confidence: "\u2014", attestation: "\u2014", status: "Not evaluated" },
              attestation: { method: "Not evaluated", result: "Not evaluated", timestamp: "\u2014" },
              connection: { protocol: "Not evaluated", encryption: "\u2014", endpoint: "\u2014", status: "Not evaluated" },
              measurements: [],
              checks: []
            };
          },
          isStarted() {
            var _a3;
            return Boolean((_a3 = this.runState) == null ? void 0 : _a3.runId);
          },
          isComplete() {
            var _a3;
            return Boolean((_a3 = this.runState) == null ? void 0 : _a3.terminal);
          },
          isServicePending() {
            var _a3, _b;
            return ((_b = (_a3 = this.runState) == null ? void 0 : _a3.serviceRequest) == null ? void 0 : _b.status) === "pending";
          },
          isHttpSampleMode() {
            return this.adapterMode === "http-sample";
          },
          serviceScenarioDisabled() {
            return !this.canOperate || !this.isHttpSampleMode || this.selectedScenarioId !== "atlas-successful-call" || this.isStarted || this.loading;
          },
          serviceScenarioEvidence() {
            if(this.adapterMode === "token")return "Not applicable · service token scopes determine the result";
            var _a3;
            return this.isHttpSampleMode && this.selectedScenarioId === "atlas-successful-call" ? ((_a3 = this.runState) == null ? void 0 : _a3.serviceScenario) || this.selectedServiceScenario : "Not applicable \u2014 fixture mode";
          },
          isUnavailable() {
            return !this.flowAvailable || this.connectionState !== "connected";
          },
          runLabel() {
            if (this.identityMode && !this.isAuthenticated) return "Login required";
            if (!this.canOperate) return "Observer \xB7 Read only";
            if (this.isServicePending) return "Awaiting Participant\u2026";
            if (this.loading) return "Sending\u2026";
            if (this.isUnavailable) return this.connectionState === "connecting" ? "Connecting to flow\u2026" : "Flow unavailable";
            if (!this.isStarted) return "Run journey";
            if (this.isComplete) return "Run complete";
            return `Continue to step ${this.activeStep + 1}`;
          },
          decisionStatus() {
            if (!this.isComplete) return "Pending";
            return this.runState.terminalStatus || (this.runState.result === "success" ? "Granted" : this.scenario.tone === "warning" ? "Unavailable" : "Refused");
          },
          eventMessages() {
            var _a3;
            return (((_a3 = this.runState) == null ? void 0 : _a3.evidence) || []).map((item) => {
              var _a4, _b, _c, _d, _e;
              return {
                at: item.timestamp && Number.isFinite(Date.parse(item.timestamp)) ? new Date(item.timestamp).toISOString().slice(11, 23) : "Unknown",
                direction: item.data?.mode === "token" ? (item.data.ok === false ? "Participant error" : "Token response") : ((_a4 = item.data) == null ? void 0 : _a4.unavailable) ? "Unavailable" : ((_b = item.data) == null ? void 0 : _b.blocked) ? "Blocked" : "Fixture",
                text: ((_c = item.data) == null ? void 0 : _c.contractEvent) ? `${item.data.source} \xB7 ${item.data.kind} \xB7 ${item.data.state}${item.data.reasonCode ? " \xB7 " + item.data.reasonCode : ""}${item.data.ruleId ? " \xB7 " + item.data.ruleId : ""} \u2014 ${item.detail}` : item.detail,
                status: ((_d = item.data) == null ? void 0 : _d.unavailable) ? "Unavailable" : ((_e = item.data) == null ? void 0 : _e.blocked) ? "Blocked" : item.data?.outcome === "error" ? "Error" : "Sent"
              };
            });
          }
        },
        watch: {
          // A real adapter drafted for a role that is no longer approved goes back to mock.
          realApproved(approved) {
            if (!approved && this.draftConfig.adapter === "real") { this.draftConfig.adapter = "mock"; this.clearConfigError(); }
          }
        },
        mounted() {
          if (this.identityMode) {
            this.stopIdentityObserver = onIdentity((value) => {
              this.identity = value;
              if (value.state !== "authenticated") {
                this.sessionEpoch++;
                this.previewEpoch++;
                this.configRecord = null;
                this.configNotice = this.configConfirm = this.configLookup = this.pendingHook = "";
                this.configStatusStale = false;
                this.stopFeed();
                this.feedRunInput = this.feedRunOverride = this.feedRunError = "";
                this.trainSaved=null; this.trainCredential=null; this.trainReadiness=null;
                this.trainStale=false;
                clearTimeout(this.pendingPoll);
                this.pendingPoll = null;
                if (["logged out", "expired"].includes(value.state)) {
                  clearTimeout(this.identityPoll);
                  this.identityPoll = null;
                }
                this.epoch += 1;
                this.runState = null;
                this.scenarioHookResult = null;
                this.scenarioEvidence = null;
                this.scenarioEvidenceId = this.scenarioEvidenceError = "";
                this.flowAvailable = false;
                this.draftPreview = null;
              } else if (this.activeView === "security-feed" && !this.feedTimer && this.feedStatus === "Waiting for feed") {
                void this.pollFeed();
              }
            });
            void this.pollIdentity();
            return;
          }
          this.stopConnectionObserver = onModuleConnection((state2) => {
            const wasConnected = this.connectionState === "connected";
            this.connectionState = state2;
            if (state2 !== "connected") {
              this.flowAvailable = false;
              return;
            }
            if (!wasConnected) void this.syncStatus();
          });
          void this.syncStatus();
        },
        beforeUnmount() {
          this.sessionEpoch++;
          this.previewEpoch++;
          this.identityPollDisposed = true;
          this.stopFeed();
          var _a3, _b;
          (_a3 = this.stopIdentityObserver) == null ? void 0 : _a3.call(this);
          clearTimeout(this.identityPoll);
          (_b = this.stopConnectionObserver) == null ? void 0 : _b.call(this);
          clearTimeout(this.pendingPoll);
          this.epoch += 1;
        },
        methods: {
          stopFeed() {
            clearTimeout(this.feedTimer); clearTimeout(this.feedDeadline);
            this.feedTimer = null; this.feedDeadline = null;
            this.feedEpoch++; this.feedBusy = false; this.feedChoices = [];
            this.securityFeed = null; this.feedStatus = "Waiting for feed";
          },
          selectFeedRun() {
            const run = this.feedRunInput.trim();
            this.feedRunError = "";
            if (run && !/^[A-Za-z0-9._-]{1,64}$/.test(run)) {
              this.feedRunError = "Use 1–64 letters, digits, dots, underscores or hyphens.";
              return;
            }
            this.feedRunOverride = run;
            this.stopFeed();
            void this.pollFeed();
          },
          async pollFeed() {
            if (!this.identityMode || !this.isAuthenticated || this.activeView !== "security-feed" || this.feedBusy) return;
            const epoch = this.feedEpoch;
            const runId = this.feedRunOverride;
            const active = () => epoch === this.feedEpoch && this.isAuthenticated && this.activeView === "security-feed";
            clearTimeout(this.feedTimer); this.feedTimer = null; this.feedBusy = true;
            const disconnected = () => {
              this.feedStatus = "UNKNOWN (VIS-DISCONNECTED)";
              if (!this.securityFeed) return;
              this.securityFeed = {...this.securityFeed, connected:false, panels:Object.fromEntries(
                Object.entries(this.securityFeed.panels).map(([source,panel]) => [
                  source, {...panel,state:"UNKNOWN",unavailable_reason:"VIS-DISCONNECTED"}
                ])
              )};
            };
            let expired = false;
            this.feedDeadline = setTimeout(() => { expired = true; if (active()) disconnected(); }, 4000);
            let retry = true;
            try {
              const data = await identityCommand("security-feed-status", runId ? {runId} : {});
              if (!active() || expired) return;
              const feed = data?.feed;
              if (feed?.available === false) {
                this.securityFeed = null;
                if (feed.reasonCode === "FEED_UNCONFIGURED") {
                  this.feedStatus = "Unavailable: feed not configured";
                  retry = false;
                } else if (feed.reasonCode === "FEED_RUN_REQUIRED") {
                  this.feedRunOverride = "";
                  if (runId && this.feedRunInput.trim() === runId) this.feedRunInput = "";
                  this.feedChoices = Array.isArray(feed.choices) ? feed.choices.filter(id =>
                    typeof id === "string" && /^[A-Za-z0-9._-]{1,64}$/.test(id)).slice(0,16) : [];
                  this.feedStatus = this.feedChoices.length ?
                    (runId ? "Run unavailable. Select a configured producer run." : "Select a configured producer run.") :
                    "No producer runs configured. Enter an approved run ID for a manual check.";
                  retry = false;
                } else {
                  this.feedStatus = "UNKNOWN (" + (feed.reasonCode === "FEED_BUSY" ? "Feed busy" : "VIS-DISCONNECTED") + ")";
                }
                return;
              }
              if (feed?.source !== "IF-01" || feed.version !== 2 || !runId || feed.run_id !== runId ||
                  !feed.panels || typeof feed.panels !== "object" || Array.isArray(feed.panels) ||
                  Object.values(feed.panels).some(panel => typeof panel?.state !== "string" || !panel.state.trim())) throw Error();
              const panels = Object.fromEntries(Object.entries(feed.panels).map(([source, panel]) => {
                if (feed.connected === true && !panel.unavailable_reason) return [source, panel];
                return [source, {...panel, state:"UNKNOWN", unavailable_reason:panel.unavailable_reason || feed.reasonCode || "VIS-DISCONNECTED"}];
              }));
              const history = Array.isArray(feed.history) ? feed.history.filter(e => e && Number.isSafeInteger(e.seq) &&
                typeof e.state === "string" && typeof e.source === "string").slice(-50) : [];
              this.securityFeed = {...feed, panels, history};
              const labels = {
                FEED_CONNECTING:"Waiting for snapshot and events",
                FEED_UNKNOWN_RUN:"UNKNOWN: Run not found",
                FEED_EVICTED_RUN:"UNKNOWN: Run was evicted; use exported logs",
                FEED_INVALID_DATA:"UNKNOWN: Invalid feed response",
                "VIS-STALE":"UNKNOWN (VIS-STALE)",
                "VIS-DISCONNECTED":"UNKNOWN (VIS-DISCONNECTED)"
              };
              const unknown = Object.values(panels).filter(panel => panel.state === "UNKNOWN").length;
              this.feedStatus = feed.connected === true ?
                (unknown ? "Connected · " + unknown + " unknown of " + Object.keys(panels).length + " sources" : "Connected") :
                labels[feed.reasonCode] || "UNKNOWN (VIS-DISCONNECTED)";
              retry = feed.reasonCode !== "FEED_EVICTED_RUN";
            } catch {
              if (active()) disconnected();
            } finally {
              if (epoch === this.feedEpoch) {
                clearTimeout(this.feedDeadline); this.feedDeadline = null; this.feedBusy = false;
                if (retry && active()) this.feedTimer = setTimeout(() => void this.pollFeed(), 2000);
              }
            }
          },
          async pollIdentity() {
            if (this.identityPollBusy || this.identityPollDisposed) return;
            clearTimeout(this.identityPoll);
            this.identityPoll = null;
            if (["logged out", "expired"].includes(this.identity.state)) return;
            if (this.loginBusy) {
              this.identityPoll = setTimeout(() => void this.pollIdentity(), 2000);
              return;
            }
            this.identityPollBusy = true;
            try {
              const value = await refreshIdentity();
              if (this.identityPollDisposed || ["logged out", "expired"].includes(value.state)) return;
              if (value.state === "authenticated" && !this.loading && !this.isServicePending) await this.syncStatus();
              if (this.identityPollDisposed || ["logged out", "expired"].includes(this.identity.state)) return;
              this.identityRetryDelay = value.state === "unavailable" ? Math.min(this.identityRetryDelay * 2, 30000) : 2000;
              this.identityPoll = setTimeout(() => void this.pollIdentity(), this.identityRetryDelay);
            } finally {
              this.identityPollBusy = false;
            }
          },
          loginViewer() {
            if (this.passwordMode) {
              this.loginFormOpen = true;
              return;
            }
            login();
          },
          async submitPasswordLogin() {
            if (this.loginBusy) return;
            this.loginBusy = true;
            this.loginError = "";
            const password = this.loginPassword;
            this.loginPassword = "";
            try {
              await passwordLogin(this.loginUsername, password);
              this.loginFormOpen = false;
              this.errorMessage = "";
              await this.syncStatus();
              void this.pollIdentity();
            } catch (error) {
              const messages = { DIRECT_GRANT_DISABLED: "Keycloak has not enabled username/password login for ztd-ui yet.", INVALID_CREDENTIALS: "Login rejected. Check your credentials; the account may also require setup in Keycloak.", CLIENT_NOT_ALLOWED: "Keycloak rejected the UI client.", LOGIN_RATE_LIMIT: "Too many login attempts. Please wait a minute.", IDENTITY_PROVIDER_UNAVAILABLE: "Keycloak is unavailable. Try again.", INVALID_LOGIN_RESPONSE: "Keycloak returned an invalid identity response.", LOGIN_SERVICE_UNAVAILABLE: "The login endpoint is not available." };
              this.loginError = messages[error.code] || "Login failed (" + (error.code || "CONNECTION_FAILED") + ").";
            } finally {
              this.loginPassword = "";
              this.loginBusy = false;
            }
          },
          async logoutViewer() {
            try {
              await logout();
            } catch (error) {
              this.errorMessage = "Logout failed (" + (error.code || "IDENTITY_UNAVAILABLE") + ").";
            }
          },
          applyFlowState(state2, response = null) {
            if (!state2 && this.runState?.adapterMode === "token") {
              this.selectedScenarioId = "atlas-successful-call";
            }
            this.runState = state2 || null;
            if (Array.isArray(response == null ? void 0 : response.atlasCatalog)) {
              this.atlasCatalog = response.atlasCatalog;
              this.scenarioOptions = this.atlasCatalog.filter(s => s && typeof s.id === "string" && typeof s.label === "string").map(s => ({id:s.id,label:s.label}));
            }
            if (state2 == null ? void 0 : state2.variant) this.selectedVariant = state2.variant;
            if (response == null ? void 0 : response.adapterMode) this.adapterMode = response.adapterMode;
            if (response == null ? void 0 : response.transport) this.transport = response.transport;
            if (state2 == null ? void 0 : state2.adapterMode) this.adapterMode = state2.adapterMode;
            if (state2 == null ? void 0 : state2.transport) this.transport = state2.transport;
            if (state2 == null ? void 0 : state2.scenario) this.selectedScenarioId = state2.scenario;
            if (state2 == null ? void 0 : state2.serviceScenario) this.selectedServiceScenario = state2.serviceScenario;
            this.flowAvailable = true;
            this.connectionState = "connected";
            this.lastSyncedAt = (/* @__PURE__ */ new Date()).toISOString();
            clearTimeout(this.pendingPoll);
            this.pendingPoll = this.isServicePending ? setTimeout(() => void this.syncStatus(), 500) : null;
          },
          describeError(error, action) {
            const code = (error == null ? void 0 : error.code) || "UNKNOWN";
            if (TRANSPORT_CODES.has(code)) {
              this.flowAvailable = false;
              return code === "MODULE_CONNECTION_LOST" || code === "MODULE_TIMEOUT" ? `${action} result unknown: the Journey flow connection was lost (${code}). The command was not retried; state will be re-read from the flow.` : `Journey flow unavailable (${code}). No local result is shown.`;
            }
            return `${action} rejected by the Journey flow (${code})${(error == null ? void 0 : error.detail) ? `: ${error.detail}` : "."}`;
          },
          async syncStatus() {
            const epoch = ++this.epoch;
            try {
              const response = await callModule("journey", "status");
              if (epoch !== this.epoch) return;
              this.applyFlowState(response == null ? void 0 : response.state, response);
            } catch (error) {
              if (epoch !== this.epoch) return;
              this.flowAvailable = false;
              this.errorMessage = this.describeError(error, "Status");
            }
          },
          async dispatch(type, data, action) {
            var _a3, _b;
            if (!this.canOperate) {
              this.errorMessage = "denied \u2014 UI-NOT-AUTHORISED";
              return;
            }
            if (this.loading || this.isUnavailable) return;
            const epoch = ++this.epoch;
            const expectedRunId = ((_a3 = this.runState) == null ? void 0 : _a3.runId) || null;
            this.loading = true;
            this.errorMessage = "";
            try {
              const response = await callModule("journey", type, { commandId: crypto.randomUUID(), ...data });
              if (epoch !== this.epoch) return;
              const nextRunId = ((_b = response == null ? void 0 : response.state) == null ? void 0 : _b.runId) || null;
              if (type === "next" && nextRunId !== expectedRunId) {
                await this.resyncAfter(epoch);
                return;
              }
              if (type === "reset" && !(response == null ? void 0 : response.reset)) {
                await this.resyncAfter(epoch);
                return;
              }
              this.applyFlowState(response == null ? void 0 : response.state, response);
            } catch (error) {
              if (epoch !== this.epoch) return;
              this.errorMessage = this.describeError(error, action);
              if (error.attemptId) this.scenarioEvidenceId = error.attemptId;
              if (RESYNC_CODES.has(error == null ? void 0 : error.code) || (error == null ? void 0 : error.code) === "MODULE_TIMEOUT") await this.resyncAfter(epoch);
            } finally {
              this.loading = false;
            }
          },
          async resyncAfter(epoch) {
            if (epoch !== this.epoch) return;
            this.loading = false;
            const message = this.errorMessage;
            await this.syncStatus();
            if (message && !this.errorMessage) this.errorMessage = message;
          },
          runNext() {
            if (this.isComplete || this.identity.scenarioLive || this.identity.scenarioMode === "unavailable" || this.scenarioHookBusy) return;
            return this.isStarted ? this.dispatch("next", { runId: this.runState.runId }, "Continue") : this.dispatch("start", {
              scenario: this.selectedScenarioId,
              profile: this.profile,
              ...this.selectedScenarioId === "atlas-wrong-scope" ? { variant: this.selectedVariant } : {},
              ...this.isHttpSampleMode ? { serviceScenario: this.selectedServiceScenario } : {}
            }, "Run");
          },
          hookDiagnostics(record) {
            const details = [];
            if (record?.step) details.push("Failed step: " + record.step);
            if (record?.failureCode) details.push("Category: " + record.failureCode);
            if (typeof record?.runnerCode === "string" && /^HOOK-[A-Z0-9-]{1,63}$/.test(record.runnerCode))
              details.push("Runner reason: " + record.runnerCode);
            return details.join(" · ");
          },
          hookStepResult(step) {
            if (step.result === undefined) return "";
            if (step.step !== "acquire-route") return JSON.stringify(step.result);
            const result = step.result;
            if (result?.outcome === "activated") return "Activated";
            if (result?.outcome === "refused") return ["Refused", result.code,
              result.cause ? "Cause: " + result.cause : "No cause supplied"].filter(Boolean).join(" · ");
            return "Outcome unknown";
          },
          async loadScenarioEvidence() {
            const id = this.scenarioEvidenceId.trim();
            this.scenarioEvidence = null;
            this.scenarioEvidenceError = "";
            if (!id || !(this.identity.scenarioFixtures || this.identity.scenarioLive)) return;
            const session = this.sessionEpoch;
            const key = /^[a-f0-9-]{36}$/.test(id) ? "runId" : "attemptId";
            try {
              const data = await identityCommand("scenario-evidence",{[key]:id});
              if (session === this.sessionEpoch && this.isAuthenticated && this.scenarioEvidenceId.trim()===id) this.scenarioEvidence=data.evidence;
            } catch (error) {
              if (session === this.sessionEpoch && this.isAuthenticated && this.scenarioEvidenceId.trim()===id)
                this.scenarioEvidenceError = error.code || "SCENARIO_EVIDENCE_UNAVAILABLE";
            }
          },
          async scenarioHook(hook) {
            const live = this.identity.scenarioLive === true;
            if (!(live || this.identity.scenarioFixtures) || this.scenarioHookBusy || this.scenarioBusy || this.loading) return;
            if (!["reset","revoke","tamper"].includes(hook) || live && (hook === "tamper" || hook === "revoke" && !this.liveReady)) return;
            if (!this.canOperate) { this.errorMessage = "denied · UI-NOT-AUTHORISED"; return; }
            if (live && this.pendingHook !== hook) { this.pendingHook = hook; return; }
            this.pendingHook = "";
            const session = this.sessionEpoch;
            const input = hook === "revoke" ? {profile:"participant-reader"} :
              hook === "tamper" ? {gateway:"gateway-b",measurement:Array.from(crypto.getRandomValues(new Uint8Array(32)), byte => byte.toString(16).padStart(2,"0")).join("")} : {};
            this.scenarioHookBusy = true;
            this.errorMessage = "";
            this.scenarioHookResult = null;
            this.scenarioEvidence = null;
            this.scenarioEvidenceId = this.scenarioEvidenceError = "";
            try {
              const reply = await identityCommand("scenario-" + hook,input);
              if (!this.isAuthenticated || session !== this.sessionEpoch) return;
              this.scenarioHookResult = reply.scenario;
              this.scenarioEvidenceId = reply.scenario.runId || reply.scenario.attemptId;
              if (hook === "reset") { this.runState = null; await this.syncStatus(); }
            } catch (error) {
              if (!this.isAuthenticated || session !== this.sessionEpoch) return;
              this.scenarioHookResult = error.scenario || null;
              if (error.scenario) this.scenarioEvidenceId = error.scenario.runId || error.scenario.attemptId;
              this.errorMessage = (error.httpStatus === 403 ? "denied · " :
                error.httpStatus === 409 ? "Conflict · " : "") + (error.code || "SCENARIO_HOOK_FAILED");
            } finally {
              if (live && this.isAuthenticated && session === this.sessionEpoch) await this.pollIdentity();
              this.scenarioHookBusy = false;
            }
          },
          resetJourney() {
            if (this.identity.scenarioFixtures) return this.scenarioHook("reset");
            if (!this.isStarted) return;
            return this.dispatch("reset", { runId: this.runState.runId }, "Reset");
          },
          async retryFlow() {
            this.errorMessage = "";
            try {
              await retryModuleConnection();
            } catch (error) {
              this.errorMessage = this.describeError(error, "Reconnect");
              return;
            }
            await this.syncStatus();
          },
          selectScenario(event) {
            var _a3;
            const value = (_a3 = event == null ? void 0 : event.target) == null ? void 0 : _a3.value;
            if (this.canOperate && !this.isStarted && this.scenarioOptions.some((entry) => entry.id === value)) {
              this.selectedScenarioId = value;
              this.selectedVariant = "rule-deny";
            }
            this.errorMessage = "";
          },
          selectServiceScenario(event) {
            var _a3;
            const value = (_a3 = event == null ? void 0 : event.target) == null ? void 0 : _a3.value;
            if (!this.serviceScenarioDisabled && this.serviceScenarioOptions.some((entry) => entry.id === value)) this.selectedServiceScenario = value;
            this.errorMessage = "";
          },
          statusClass(value) {
            const normalized = String(value).trim().toLowerCase();
            if (/^(unavailable|unknown|conditional|stale|disconnected|not observed)\b/.test(normalized)) return "status-warning";
            if (/^(fail(?:ed)?|revoked|refused|denied|blocked|mismatch|invalid|untrusted|expired|error|rejected)\b/.test(normalized)) return "status-danger";
            if (/^(pass(?:ed)?|valid|trusted|verified|granted|sent|protected|allowed|ready)(?: \(fixture\))?$/.test(normalized)) return "status-success";
            return "status-neutral";
          },
          showObserved(value) {
            return !["", "\u2014", "not evaluated", "skipped", "unavailable"].includes(String(value || "").trim().toLowerCase());
          },
          async trainCommand(operation) {
            if (!this.isAuthenticated || this.trainLoading) return;
            if (!['status', 'read', 'credential'].includes(operation)) return;
            this.trainStatusError = "";
            this.trainLoading = true;
            const epoch = this.sessionEpoch;
            try {
              const data = await identityCommand('train-' + operation);
              if (epoch !== this.sessionEpoch || !this.isAuthenticated) return;
              if (operation === 'status') this.trainReadiness = data.train;
              else if (operation === 'credential') this.trainCredential = data.train.result;
              else { this.trainSaved = data.train.saved; this.trainStale = false; }
            } catch (error) {
              if (epoch === this.sessionEpoch && this.isAuthenticated) {
                this.trainStatusError = error?.code === 'TRAIN_FRAMEWORK_UNAVAILABLE'
                  ? 'Unavailable: TRAIN framework is not configured.'
                  : 'Unavailable: could not read from TRAIN.';
                if (operation === 'credential') this.trainCredential = null;
                if (operation === 'read') this.trainStale = Boolean(this.trainSaved);
                if (operation === 'status') this.trainReadiness = null;
              }
            } finally { this.trainLoading = false; }
          },
          checkTrainReadiness() { return this.trainCommand('status'); },
          changeConfigKind() {
            const targets = {"trust-zone":"zone-a", "policy-ref":"guard-a", measurement:"zone-a-gateway", "mock-replacement":"participant-backend",
              "protected-resource":"sample-report", "participant-backend":"journey", "attestation-procedure":"zone-a-zone-b", "dns-record":"zone-a-trust-list"};
            this.draftConfig.target = targets[this.draftConfig.kind]; this.clearConfigError();
            this.configErrors = {}; this.configError = "";
          },
          clearConfigError(field) {
            this.previewEpoch++;
            this.configConfirm = "";
            this.draftPreview = null;
            this.configError = "";
            if (field) this.configErrors = {...this.configErrors, [field]: ""};
          },
          currentDraft() {
            const d = this.draftConfig;
            const payload = d.kind === "trust-zone" ? {zone:d.target} :
              d.kind === "policy-ref" ? {bundle:d.bundle.trim(), revision:d.revision.trim()} :
              d.kind === "measurement" ? {digest:d.digest.trim().toLowerCase()} :
              d.kind === "protected-resource" ? {endpoint:d.endpoint} :
              d.kind === "participant-backend" ? {backend:d.backend} :
              d.kind === "attestation-procedure" ? {mode:d.mode} :
              d.kind === "dns-record" ? {uri:d.uri.trim()} : {adapter:d.adapter};
            return {kind:d.kind, target:d.target, payload};
          },
          async previewDraft() {
            if (this.configBusy) return;
            const epoch = ++this.previewEpoch;
            this.configConfirm = "";
            this.draftPreview = null; this.configErrors = {}; this.configError = "";
            if (!this.canOperate) { this.configError = "Configuration preview is not permitted (CFG-NOT-AUTHORISED)."; return; }
            const d = this.draftConfig;
            const change = this.currentDraft();
            const {payload} = change;
            if (d.kind === "measurement" && !/^sha256:[0-9a-fA-F]{64}$/.test(payload.digest)) {
              this.configErrors = {digest: "Enter sha256: followed by exactly 64 hexadecimal characters."};
              this.$nextTick(() => this.$refs.measurementDigest?.focus()); return;
            }
            if (d.kind === "dns-record" && !/^https:\/\/[^\s?#@]{1,192}$/.test(payload.uri)) {
              this.configErrors = {uri: "Enter an https:// address without query, fragment or credentials."};
              this.$nextTick(() => this.$refs.dnsUri?.focus()); return;
            }
            if (d.kind === "policy-ref" && (!payload.bundle || !payload.revision)) {
              this.configErrors = {bundle: payload.bundle ? "" : "Enter a policy bundle.", revision: payload.revision ? "" : "Enter a policy revision."};
              this.$nextTick(() => (payload.bundle ? this.$refs.policyRevision : this.$refs.policyBundle)?.focus()); return;
            }
            if (this.identityMode) {
              try {
                const response = await identityCommand("config-preview", change);
                if (epoch === this.previewEpoch && this.isAuthenticated) this.draftPreview = response.preview;
              } catch (error) {
                if (epoch === this.previewEpoch) this.configError = "Configuration preview rejected (" + (error.code || "unavailable") + ").";
              }
              return;
            }
            this.draftPreview = {...change, phase:"preview", validation:d.kind === "policy-ref" ? "awaiting-registry" : "local-schema-valid"};
          },
          async governedChange(operation) {
            if (!this.governedConfig || this.configBusy || !["status","submit","revert"].includes(operation)) return;
            const id = this.configLookup.trim();
            const mutating = operation !== "status";
            if (mutating && !this.canOperate || operation === "revert" && !this.canRevert || operation !== "submit" && !id) return;
            const input = operation === "submit" ? this.currentDraft() : {change_id:id};
            if (operation === "submit") {
              const preview = this.draftPreview;
              if (preview?.phase !== "preview" || preview.kind !== input.kind || preview.target !== input.target ||
                  JSON.stringify(preview.payload) !== JSON.stringify(input.payload)) {
                this.configError = "Preview the current draft before submitting it.";
                this.clearPendingChange();
                return;
              }
            }
            if (mutating && this.configConfirm !== operation) { this.configConfirm = operation; return; }
            this.configConfirm = this.configNotice = "";
            this.configBusy = true;
            const session = this.sessionEpoch;
            if (mutating) { this.previewEpoch++; this.draftPreview = null; }
            try {
              const record = await identityCommand("config-" + operation, input);
              if (session !== this.sessionEpoch || !this.governedConfig) return;
              if (!record?.change?.change_id || typeof record.change.change_id !== "string" ||
                  operation === "status" && record.change.change_id !== id ||
                  operation === "revert" && record.change.change_id === id) throw Error();
              this.configLookup = record.change.change_id;
              this.configRecord = record;
              this.configStatusStale = false;
            } catch (error) {
              if (session !== this.sessionEpoch) return;
              if (mutating && error.change?.change?.change_id) {
                this.configLookup = error.change.change.change_id;
                this.configRecord = error.change;
                this.configStatusStale = false;
                return;
              }
              this.configStatusStale = true;
              this.configNotice = (!mutating ? "Could not retrieve the change." :
                error.httpStatus >= 400 && error.httpStatus < 500 ? "Request rejected by the review service." :
                "Submission unconfirmed. Reconcile with the reviewer before retrying.") + (error.code ? " " + error.code : "");
            } finally { this.configBusy = false; }
          },
          clearPendingChange() {
            this.configConfirm = "";
            this.draftPreview = null;
          },
          setActiveView(view) {
            if (!["journey", "evidence", "configuration", "participant", "security-feed"].includes(view)) return;
            this.pendingHook = this.configConfirm = "";
            this.stopFeed();
            this.activeView = view;
            if(view==='security-feed' && this.isAuthenticated)void this.pollFeed();
            this.$nextTick(() => {
              if (!this.$refs.mainContent) return;
              this.$refs.mainContent.scrollTop = 0;
              this.$refs.mainContent.focus({ preventScroll: true });
            });
          }
        },
        template: `
    <div class="app-shell">
      <svg class="icon-sprite" aria-hidden="true">
        <symbol id="icon-route" viewBox="0 0 24 24"><circle cx="6" cy="18" r="2"/><circle cx="18" cy="6" r="2"/><path d="M8 18h3a3 3 0 0 0 3-3v-6a3 3 0 0 1 3-3"/></symbol>
        <symbol id="icon-participant" viewBox="0 0 24 24"><circle cx="12" cy="7" r="4"/><path d="M4 21v-2a7 6 0 0 1 7-6h2a7 6 0 0 1 7 6v2Z"/></symbol>
        <symbol id="icon-feed" viewBox="0 0 24 24"><path d="M2 12h5l3-8 4 16 3-8h5"/></symbol>
        <symbol id="icon-evidence" viewBox="0 0 24 24"><path d="M7 3h10v18H7z"/><path d="M9 8h6M9 12h6M9 16h4"/></symbol>
        <symbol id="icon-settings" viewBox="0 0 24 24"><circle cx="12" cy="12" r="3"/><path d="M19 12a7 7 0 0 0-.1-1l2-1.5-2-3.4-2.4 1a8 8 0 0 0-1.8-1L14.4 3h-4.8l-.3 3.1a8 8 0 0 0-1.8 1l-2.4-1-2 3.4 2 1.5a7 7 0 0 0 0 2l-2 1.5 2 3.4 2.4-1a8 8 0 0 0 1.8 1l.3 3.1h4.8l.3-3.1a8 8 0 0 0 1.8-1l2.4 1 2-3.4-2-1.5a7 7 0 0 0 .1-1Z"/></symbol>
        <symbol id="icon-shield" viewBox="0 0 24 24"><path d="M12 3 5 6v5c0 4.6 2.8 8.2 7 10 4.2-1.8 7-5.4 7-10V6l-7-3Z"/><path d="m9 12 2 2 4-5"/></symbol>
        <symbol id="icon-lock" viewBox="0 0 24 24"><rect x="5" y="10" width="14" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/></symbol>
      </svg>

      <aside class="sidebar">
        <button class="brand" type="button" @click="setActiveView('journey')" aria-label="FACIS Zero Trust home"><span class="brand-mark"><shell-icon name="shield" /></span><span><strong><img src="./assets/Facis-logo.svg" alt="FACIS" width="63" height="22" /></strong><small>Zero Trust Demonstrator</small></span></button>
        <nav class="primary-nav" aria-label="Primary navigation">
          <p class="nav-label">Demonstrator</p>
          <button class="nav-item" :class="{ active: activeView === 'journey' }" type="button" aria-label="Journey" @click="setActiveView('journey')" :aria-current="activeView === 'journey' ? 'page' : null"><shell-icon name="route" /><span>Journey</span></button>
          <button class="nav-item" :class="{ active: activeView === 'participant' }" type="button" aria-label="Zone A reports" :aria-current="activeView === 'participant' ? 'page' : null" @click="setActiveView('participant')"><shell-icon name="participant" /><span>Zone A reports</span></button>
          <button class="nav-item" :class="{ active: activeView === 'evidence' }" type="button" aria-label="Evidence" @click="setActiveView('evidence')" :aria-current="activeView === 'evidence' ? 'page' : null"><shell-icon name="evidence" /><span>Evidence</span></button>
          <button v-if="identityMode" class="nav-item" :class="{ active: activeView === 'security-feed' }" type="button" aria-label="Security feed" @click="setActiveView('security-feed')" :aria-current="activeView === 'security-feed' ? 'page' : null"><shell-icon name="feed" /><span>Security feed</span></button>
          <button class="nav-item" :class="{ active: activeView === 'configuration' }" type="button" aria-label="Configuration" @click="setActiveView('configuration')" :aria-current="activeView === 'configuration' ? 'page' : null"><shell-icon name="settings" /><span>Configuration</span><span v-if="!governedConfig" class="soon">Preview only</span></button>
        </nav>
        <div class="environment-card"><div><strong>Demonstration mode</strong><small>{{ activeView === 'participant' ? 'External operator evidence' : activeView === 'security-feed' ? 'IF-01 observations' : journeySource }}</small></div></div>
      </aside>

      <div class="workspace">
        <header class="topbar"><div><span class="eyebrow">Security journey workspace</span><h1>Zero Trust access decision</h1></div><div class="header-actions"><span v-if="identityMode && isAuthenticated" class="identity-label">{{ identity.username }} \xB7 {{ identity.role }}</span><button v-if="identityMode && isAuthenticated" type="button" class="login-button" @click="logoutViewer">Log out</button><button v-else-if="identityMode" type="button" class="login-button" @click="loginViewer"><shell-icon name="lock" /> Log in</button><button v-else type="button" class="login-button" disabled><shell-icon name="lock" /> Live login unavailable</button></div></header>

        <main id="main-content" ref="mainContent" class="main-content" tabindex="-1">
          <section v-if="identityMode" class="notice" role="status"><div class="notice-icon">i</div><div><strong>{{ identity.state === "authenticated" ? (canOperate ? "Operator session" : "Observer \xB7 Read only") : identity.state }}</strong><p v-if="!isAuthenticated">Log in to continue. An expired session requires re-authentication.</p><p v-if="errorMessage" class="danger-text" role="alert">{{ errorMessage }}</p></div></section>
          <section v-if="identityMode && passwordMode && !isAuthenticated && loginFormOpen" class="login-panel stage-panel" aria-labelledby="login-title">
            <form @submit.prevent="submitPasswordLogin" class="login-form">
              <span class="section-kicker">Viewer identity</span><h2 id="login-title">Log in</h2><p>Your identity is checked by Keycloak. Fixture and token results are labelled separately.</p>
              <label class="config-field"><span>Username</span><input v-model="loginUsername" name="username" type="text" autocomplete="username" required maxlength="254" :disabled="loginBusy" /></label>
              <label class="config-field"><span>Password</span><input v-model="loginPassword" name="password" type="password" autocomplete="current-password" required maxlength="4096" :disabled="loginBusy" /></label>
              <p v-if="loginError" class="danger-text" role="alert">{{ loginError }}</p>
              <button class="primary-button interactive" type="submit" :disabled="loginBusy" :aria-busy="loginBusy">{{ loginBusy ? 'Checking identity\u2026' : 'Log in' }}</button>
            </form>
          </section>
          <div v-if="isAuthenticated">
          <section v-if="activeView === 'security-feed'" class="panel participant-panel" aria-labelledby="feed-title">
            <h2 id="feed-title">Security feed</h2>
            <p id="feed-help">Select the Guard, Policy or Participant run configured in ORCE. Clear the field and select View run to see both IDs. After a producer restarts, refresh its ID in ORCE. Each panel ages independently.</p>
            <form class="draft-actions" v-if="feedStatus !== 'Unavailable: feed not configured'" @submit.prevent="selectFeedRun">
              <label class="config-field"><span>Producer run ID</span><input v-model="feedRunInput" maxlength="64" @input="feedRunError = ''" :aria-describedby="feedRunError ? 'feed-help feed-error' : 'feed-help'" :aria-invalid="Boolean(feedRunError)" placeholder="guard-&lt;start time&gt;" /></label>
              <button type="submit" class="secondary-button">View run</button>
            </form>
            <div class="draft-actions" v-if="feedChoices.length" role="group" aria-label="Configured producer runs">
              <button v-for="id in feedChoices" :key="id" type="button" class="secondary-button"
                @click="feedRunInput = id; selectFeedRun()">{{ id }}</button>
            </div>
            <p v-if="feedRunError" id="feed-error" class="action-error" role="alert">{{ feedRunError }}</p>
            <p role="status">{{ feedStatus }}</p>
            <p v-if="securityFeed">Run: <code>{{ securityFeed.run_id }}</code> <span v-if="securityFeed.snapshot_seq != null"> · Snapshot {{ securityFeed.snapshot_seq }}</span><span v-if="securityFeed.last_seq != null"> · Latest sequence {{ securityFeed.last_seq }}</span></p>
            <p v-if="!securityFeed || !Object.keys(securityFeed.panels).length">No current service observations.</p>
            <ul v-else class="feed-observations">
              <li v-for="(panel, source) in securityFeed.panels" :key="source">
                <strong>{{ source }}</strong> <span class="status-pill" :class="statusClass(panel.state)">{{ panel.state }}</span>
                <p v-if="panel.unavailable_reason">Unavailable: {{ panel.unavailable_reason }}</p>
                <p v-if="panel.reason_code">{{ panel.state === 'UNKNOWN' ? 'Last observed reason' : 'Reason' }}: {{ panel.reason_code }}</p>
                <p v-if="panel.ts">{{ panel.state === 'UNKNOWN' ? 'Last observed' : 'Observed' }}: <time :datetime="panel.ts">{{ panel.ts }}</time></p>
                <p v-if="panel.kind">{{ panel.state === 'UNKNOWN' ? 'Last event' : 'Event' }}: {{ panel.kind }} <span v-if="panel.seq != null"> · Sequence {{ panel.seq }}</span></p>
                <p v-if="panel.correlation_id">Correlation: <code>{{ panel.correlation_id }}</code></p>
              </li>
            </ul>
            <template v-if="securityFeed && securityFeed.history.length">
              <h3>Recent events of this run</h3>
              <table class="feed-history">
                <thead><tr><th scope="col">Sequence</th><th scope="col">Observed</th><th scope="col">Source</th><th scope="col">Phase</th><th scope="col">State</th><th scope="col">Reason</th><th scope="col">Correlation</th></tr></thead>
                <tbody>
                  <tr v-for="item in securityFeed.history" :key="item.seq">
                    <td>{{ item.seq }}</td><td><time :datetime="item.ts">{{ item.ts }}</time></td><td>{{ item.source }}</td>
                    <td>{{ item.detail || item.kind }}</td><td>{{ item.state }}</td><td>{{ item.reason_code || '' }}</td><td><code>{{ item.correlation_id }}</code></td>
                  </tr>
                </tbody>
              </table>
            </template>
          </section>

          <section v-if="activeView === 'participant'" class="panel participant-panel" aria-labelledby="participant-title">
          <h2 id="participant-title">Zone A reports</h2>
          <p>These are operator instructions. ORCE does not request or display the reports.</p>
          <ol>
            <li><strong>Before revocation</strong> · The Zone A operator runs <code>report-read</code> on the token path. Save the fresh request ID, UTC time and result in the report record.</li>
            <li><strong>In Journey</strong> · Revoke the seeded <code>participant-reader</code> through the runner. Check the independent acquisition refusal and verify restoration. Keep the runner attempt IDs and results in a separate record.</li>
            <li><strong>After verified restore</strong> · The Zone A operator runs a new <code>report-read</code>. Save its distinct request ID, UTC time and result. Do not reuse the first response.</li>
          </ol>
          <button type="button" class="secondary-button" @click="setActiveView('journey')">Back to Journey</button>
        </section>
        <section v-show="activeView === 'journey'" class="hero-grid compact-hero">
            <section class="credential-journey" aria-labelledby="credential-title">
              <span class="section-kicker">Journey model · ORCE</span>
              <h2 id="credential-title">From credential to access</h2>
              <div class="stage-pair">
                <article>
                  <span class="stage-key">01 · Zone A · Token store</span>
                  <h3>Issuance</h3>
                  <p>After Zone A provisioning, the plan is for the demonstrator issuer to sign a fresh participant-reader SD-JWT VC for the Zone A token store.</p>
                  <strong>Fresh issuance evidence unavailable in this view</strong>
                </article>
                <article>
                  <span class="stage-key">02 · Zone B · Resource side</span>
                  <h3>Presentation and access</h3>
                  <p>The Participant presents proof. Verification, access token issuance and the Guard’s resource decision are separate steps.</p>
                  <strong>{{ journeySource }}</strong>
                </article>
              </div>
              <p><b>Wallet limit.</b> The Zone B wallet supports only the holder side of OID4VCI. The demonstrator has no OID4VCI issuer endpoint for fresh issuance to a wallet.</p>
              <details class="component-guide">
                <summary>How the components work</summary>
                <div class="stage-pair">
                  <article>
                    <h3>Planned issuance evidence</h3>
                    <ol>
                      <li><b>Issuer</b> signs the participant-reader credential for the token store once provisioning is complete.</li>
                      <li><b>Evidence</b> requires the issuance result and signed issue time. A seeded credential or a report timestamp cannot prove fresh issuance.</li>
                      <li><b>Token store</b> holds the credential for presentation. Issuance to the token store gives no evidence of delivery to the Zone B wallet.</li>
                    </ol>
                  </article>
                  <article>
                    <h3>Access path</h3>
                    <ol>
                      <li><b>Presentation.</b> The Zone A Participant requests a Zone B resource through the Connector. The verifier checks the presented proof and credential status.</li>
                      <li><b>Token issuance.</b> Verification must succeed before the Participant can obtain an access token.</li>
                      <li><b>Resource access.</b> The Guard checks policy. Insufficient scope can still cause refusal.</li>
                    </ol>
                  </article>
                </div>
                <p><b>Conceptual wallet journey.</b> An operator could request a credential offer for the wallet. A verifier could later request proof via OID4VP. The wallet would return a presentation while retaining the credential. The offer link, request delivery and OCM W-Stack roles remain proposals.</p>
                <p>ORCE coordinates the run. Use the Security feed to check service events. The Zone A operator records report-read separately. A report alone cannot prove verification or Guard approval.</p>
              </details>
            </section>
            <div class="assurance-panel"><div class="assurance-head"><span>Current run</span><strong>{{ isUnavailable ? (connectionState === 'connecting' ? 'Connecting' : 'Unavailable') : (isComplete ? decisionStatus : (isStarted ? 'In progress' : 'Ready')) }}</strong></div><dl><div><dt>Scenario</dt><dd>{{ identity.scenarioLive && !isStarted ? 'Reset and revocation' : scenario.scenarioLabel || scenario.label }}</dd></div><div><dt>{{ identity.scenarioLive ? 'Runner attempt' : 'Run' }}</dt><dd>{{ identity.scenarioLive ? (scenarioHookResult?.attemptId || 'No local attempt') : runState?.runId || (lastSyncedAt ? 'Not started' : 'Awaiting flow status') }}</dd></div><div><dt>Adapter</dt><dd>{{ identity.scenarioLive && !isStarted ? 'Scenario runner' : adapterMode }}</dd></div><div><dt>Transport</dt><dd>{{ identity.scenarioLive && !isStarted ? 'Not observed' : transport }}</dd></div></dl></div>
          </section>

          <section v-show="activeView === 'journey'" class="journey-section" aria-labelledby="journey-heading">
            <div class="section-heading"><div><span class="section-kicker">{{ journeySource }}</span><h2 id="journey-heading">The decision path</h2></div></div>
            <p class="journey-observation" role="status">{{ journeyObservation }}</p>
            <button v-if="identityMode && (identity.scenarioLive || runState?.adapterMode === 'token')" type="button" class="secondary-button" @click="setActiveView('participant')">Zone A report instructions</button>
            <p v-if="identity.scenarioMode === 'unavailable'" class="action-error" role="status">Scenario service unavailable. No action was sent.</p>
            <div v-else class="scenario-toolbar">
              <template v-if="!identity.scenarioLive">
              <label class="scenario-field"><span>Security fixture scenario</span><select :value="selectedScenarioId" @input="selectScenario" @change="selectScenario" :disabled="!canOperate || isStarted || loading" aria-label="Security fixture scenario"><option v-for="item in scenarioOptions" :key="item.id" :value="item.id">{{ item.label }}</option></select></label>
              <label class="scenario-field"><span>Final service scenario</span><select :value="selectedServiceScenario" @input="selectServiceScenario" @change="selectServiceScenario" :disabled="serviceScenarioDisabled" :aria-describedby="!isHttpSampleMode ? 'service-scenario-hint' : null" aria-label="Final service scenario"><option v-for="item in serviceScenarioOptions" :key="item.id" :value="item.id">{{ item.label }}</option></select><small v-if="!isHttpSampleMode" id="service-scenario-hint" class="scenario-hint">Available for Successful call in HTTP sample mode only.</small></label>
              <div class="scenario-copy"><strong>{{ scenario.scenarioLabel || scenario.label }}</strong><p>{{ scenario.summary }}</p><p v-if="isUnavailable && connectionState !== 'connecting'" class="danger-text" role="status">Journey flow unavailable. Results shown are not refreshed and no local outcome is produced.</p><p v-if="errorMessage" class="danger-text" role="alert">{{ errorMessage }}</p></div>
              <div class="journey-actions">
                <button v-if="isUnavailable && connectionState !== 'connecting'" class="secondary-button" type="button" @click="retryFlow" :disabled="loading">Retry connection</button>
                <button v-if="!identity.scenarioFixtures" class="secondary-button" type="button" @click="resetJourney" :disabled="!canOperate || !isStarted || loading || isUnavailable">Reset</button>
                <button class="primary-button interactive" type="button" @click="runNext" :disabled="!canOperate || isComplete || isServicePending || scenarioBusy || isUnavailable || identity.scenarioResetRequired" :aria-busy="(loading || isServicePending) ? 'true' : 'false'">{{ runLabel }}</button>
              </div>
              </template>
              <section v-if="hasScenarioControls" class="scenario-controls" aria-label="Scenario hooks">
                <strong>Scenario controls · {{ identity.scenarioLive ? 'Live hooks' : 'Fixture-only' }}</strong>
                <p v-if="identity.scenarioLive || identity.scenarioResetRequired || identity.scenarioRecoveryRequired" role="status">{{ scenarioMessage }}</p>
                <div class="draft-actions">
                  <button type="button" class="secondary-button" @click="scenarioHook('reset')" :disabled="!canOperate || scenarioBusy || !!pendingHook">Reset scenario</button>
                  <button v-if="identity.scenarioLive || selectedScenarioId === 'atlas-revoked-credential'" type="button" class="secondary-button" @click="scenarioHook('revoke')" :disabled="!canOperate || scenarioBusy || !!pendingHook || identity.scenarioResetRequired || (identity.scenarioLive && !liveReady)">{{ identity.scenarioLive ? 'Prepare live revocation' : 'Prepare fixture revocation' }}</button>
                  <button v-if="identity.scenarioFixtures && selectedScenarioId === 'atlas-tampered-measurement'" type="button" class="secondary-button" @click="scenarioHook('tamper')" :disabled="!canOperate || scenarioBusy || identity.scenarioResetRequired">Prepare gateway-b measurement fixture</button>
                </div>
                <div v-if="pendingHook && identity.scenarioLive" class="confirmation" role="group" aria-labelledby="hook-confirm">
                  <p id="hook-confirm" role="status">{{ pendingHook === 'reset' ? 'Restore the shared service and participant baseline for all users?' : 'Revoke the shared participant-reader credential? A reset will be required.' }}</p>
                  <div class="draft-actions">
                    <button class="secondary-button" type="button" @click="pendingHook=''">Cancel</button>
                    <button class="primary-button" type="button" @click="scenarioHook(pendingHook)" :disabled="!canOperate || scenarioBusy || (pendingHook === 'revoke' && !liveReady)">Confirm {{ pendingHook === 'reset' ? 'reset' : 'revocation' }}</button>
                  </div>
                </div>
                <p v-if="scenarioHookBusy" role="status">Waiting for the shared scenario operation and read-back. Keep this page open.</p>
                <p v-if="scenarioHookResult" role="status">{{ scenarioHookResult.hook }}: {{ scenarioHookResult.outcome }} ({{ scenarioHookResult.fixtureOnly ? 'fixture-only' : scenarioHookResult.mode === 'live' ? 'live hook evidence' : 'source unconfirmed' }})</p>
                <p v-if="hookDiagnostics(scenarioHookResult)" class="action-error" role="status">{{ hookDiagnostics(scenarioHookResult) }}</p>
                <ul v-if="scenarioHookResult?.steps?.length">
                  <li v-for="(step, index) in scenarioHookResult.steps" :key="index">
                    <strong>{{ step.step }}</strong><span v-if="step.result !== undefined"> · {{ hookStepResult(step) }}</span>
                    <time v-if="step.at" :datetime="step.at"> · {{ step.at }}</time>
                  </li>
                </ul>
                <form class="draft-actions" @submit.prevent="loadScenarioEvidence">
                  <label class="config-field"><span>Run or attempt ID</span><input v-model="scenarioEvidenceId" @input="scenarioEvidence=null" maxlength="43" required /></label>
                  <button type="submit" class="secondary-button">View hook evidence</button>
                </form>
                <p v-if="scenarioEvidenceError" role="alert">{{ scenarioEvidenceError }}</p>
                <ul v-if="scenarioEvidence">
                  <li v-for="row in scenarioEvidence.records" :key="row.attemptId">
                    <details>
                      <summary>{{ row.hook }}: {{ row.outcome }}{{ row.recovery ? ' (recovery)' : '' }} · {{ row.at }}</summary>
                      <p v-if="hookDiagnostics(row)" class="action-error">{{ hookDiagnostics(row) }}</p>
                      <pre>{{ JSON.stringify(row, null, 2) }}</pre>
                    </details>
                  </li>
                </ul>
              </section>
            </div>
            <div v-if="!identity.scenarioLive && runState?.adapterMode !== 'token'" class="fixture-inputs sample-metadata">
              <span><strong>Participant profile:</strong> {{ profile }}</span>
              <label v-if="selectedScenarioId === 'atlas-wrong-scope'" class="variant-field"><span>Wrong scope variant</span><select v-model="selectedVariant" :disabled="!canOperate || isStarted || loading" aria-label="Wrong scope variant"><option value="rule-deny">rule-deny</option><option value="presentation-required">presentation-required</option></select></label>
              <span v-if="selectedScenarioId === 'atlas-revoked-credential'"><strong>Credential to revoke:</strong> profile's own fixture credential \xB7 status-list bit 42 is seeded revoked</span>
              
            </div>
            <ol v-if="!identity.scenarioLive || isStarted" class="trust-path interactive-path" :style="{ '--journey-step-count': steps.length || 6 }" aria-label="Zero Trust journey progress">
              <li v-for="(step, index) in steps" :key="step[0]" :class="{ current: activeStep === index + 1, complete: runState?.checks?.[index]?.status === 'Pass', failed: runState?.checks?.[index]?.status === 'Fail', skipped: runState?.checks?.[index]?.status === 'Skipped' }" :aria-current="activeStep === index + 1 ? 'step' : null"><span class="step-index">{{ step[0] }}</span><div><strong>{{ step[1] }}</strong><p>{{ step[2] }}</p></div></li>
            </ol>
            <div v-if="(!identity.scenarioLive && identity.scenarioMode !== 'unavailable') || isStarted" class="stage-panel" :class="{ 'terminal-panel': isComplete }" aria-live="polite">
              <div class="stage-index">{{ isComplete ? decisionStatus.slice(0, 1) : String(activeStep || 1).padStart(2, '0') }}</div>
              <div v-if="isComplete" class="final-stage" :class="'outcome-' + scenario.tone">
                <span class="status-pill" :class="statusClass(decisionStatus)">{{ decisionStatus }}</span>
                <h3>{{ scenario.outcome }}</h3>
                <p>{{ scenario.reason }}</p>
                <dl class="terminal-details">
                  <div><dt>Reason code</dt><dd><code>{{ runState.reasonCode || 'Unknown' }}</code></dd></div>
                  <div v-if="runState.decisionStage"><dt>Decision stage</dt><dd>{{ runState.decisionStage }} · {{ runState.decisionDetail || 'No detail supplied' }}</dd></div>
                  <div v-if="runState.adapterMode === 'token'"><dt>Guard decision</dt><dd>{{ runState.guardDecision || 'Not independently observed' }}</dd></div>
                  <div><dt>{{ runState.failedCheck ? 'Failed or unavailable check' : 'Final check' }}</dt><dd>{{ runState.failedCheck?.name || (runState.adapterMode === 'token' ? 'Participant application response received' : 'All sample checks completed') }}</dd></div>
                  <div><dt>Transport</dt><dd>{{ runState.transport }}</dd></div>
                  <div v-if="runState.ruleId"><dt>Rule ID</dt><dd><code>{{ runState.ruleId }}</code></dd></div>
                  <div v-if="runState.presentationLink"><dt>OID4VP link (fixture)</dt><dd><code>{{ runState.presentationLink }}</code></dd></div>
                  <div v-if="runState.notExecuted?.length"><dt>Not executed</dt><dd>{{ runState.notExecuted.join(" \xB7 ") }}</dd></div>
                  <div v-if="runState.serviceRequest"><dt>Request ID</dt><dd><code>{{ runState.serviceRequest.requestId }}</code></dd></div>
                  <div v-if="runState.serviceRequest"><dt>Correlation ID</dt><dd><code>{{ runState.serviceRequest.correlationId }}</code></dd></div>
                  <div v-if="runState.serviceRequest?.respondedAt"><dt>Response observed</dt><dd>{{ runState.serviceRequest.respondedAt }}</dd></div><div v-if="runState.serviceRequest?.httpStatus"><dt>HTTP status</dt><dd>{{ runState.serviceRequest.httpStatus }}</dd></div><div v-if="runState.serviceRequest"><dt>Certificate validation</dt><dd>{{ runState.serviceRequest.tlsVerification || (runState.adapterMode === 'token' ? runState.connection?.encryption : null) || 'Not returned' }}</dd></div>
                </dl>
              </div>
              <div v-else-if="activeStep === 0"><span class="card-tag">Fixture-only \xB7 Ready</span><h3>Select a priority fixture journey</h3><p>Start evaluates the first step. Continue reveals the remaining stages, including refusal propagation. No live security component is invoked.</p></div>
              <div v-else-if="isServicePending"><span class="card-tag">{{ adapterMode === 'token' ? 'Participant token request pending' : 'Participant sample HTTPS pending' }}</span><h3>Waiting for Participant</h3><p>The resource call is pending. {{ adapterMode === 'token' ? 'No application decision observed yet.' : 'Earlier security results remain fixture-only.' }}</p></div>
              <div v-else><span class="card-tag">Fixture-only \xB7 {{ currentCheck?.source }}</span><h3>{{ currentCheck?.name }}</h3><p>{{ currentCheck?.detail }}</p><span class="status-pill" :class="statusClass(currentCheck?.status)">{{ currentCheck?.status }}</span><p v-if="currentCheck?.reasonCode"><code>{{ currentCheck.reasonCode }}</code></p></div>
            </div>
            <div v-if="isStarted" class="fixture-step-results" :aria-label="runState?.adapterMode === 'token' ? 'Token response results' : 'Fixture step results'">
              <div class="section-heading small-heading"><div><span class="section-kicker">{{ runState?.adapterMode === 'token' ? 'Token response' : 'Fixture-only' }}</span><h3>Each step's result</h3></div></div>
              <ul class="check-list"><li v-for="check in runState.checks" :key="check.id"><span class="check-marker" :class="statusClass(check.status)"></span><div><strong>{{ check.number }} \xB7 {{ check.name }}</strong><p>{{ check.source }} \xB7 {{ check.kind }} \xB7 {{ check.status === 'Not evaluated' ? 'Not evaluated' : check.detail }}</p><p v-if="check.reasonCode && check.evaluatedAt"><code>{{ check.reasonCode }}</code></p><p v-if="check.ruleId && check.evaluatedAt"><code>{{ check.ruleId }}</code></p></div><span class="status-pill" :class="statusClass(check.status)">{{ check.status }}</span></li></ul>
            </div>
          </section>

          <section v-if="isStarted" v-show="activeView === 'evidence'" class="detail-grid" aria-label="Credential and trust evidence details">
            <article class="data-card"><div class="card-head"><span class="card-tag">Credential</span><span class="status-pill" :class="statusClass(scenario.credential.status)">{{ scenario.credential.status }}</span></div><h3>{{ scenario.credential.type }}</h3><dl><div><dt>Issuer</dt><dd>{{ scenario.credential.issuer }}</dd></div><div><dt>Validity</dt><dd>{{ scenario.credential.validity }}</dd></div><div><dt>Identifier</dt><dd>{{ scenario.credential.id || "\u2014" }}</dd></div></dl></article>
            <article class="data-card"><div class="card-head"><span class="card-tag">Trust zone</span><span class="status-pill" :class="statusClass(scenario.trust.status)">{{ scenario.trust.status }}</span></div><h3>{{ scenario.trust.zone }}</h3><dl><div><dt>Membership</dt><dd>{{ scenario.trust.membershipStatus || 'Not evaluated' }}</dd></div><div><dt>Confidence</dt><dd>{{ showObserved(scenario.trust.confidence) ? scenario.trust.confidence : (scenario.trust.confidence || 'Not evaluated') }}</dd></div><div><dt>Last attestation</dt><dd>{{ showObserved(scenario.trust.attestation) ? scenario.trust.attestation : (scenario.trust.attestation || 'Not evaluated') }}</dd></div></dl></article>
            <article class="data-card"><div class="card-head"><span class="card-tag">Attestation</span><span class="status-pill" :class="statusClass(scenario.attestation.result)">{{ scenario.attestation.result }}</span></div><h3>{{ scenario.attestation.method }}</h3><dl><div><dt>Evidence signature</dt><dd>{{ scenario.attestation.signatureStatus || 'Not evaluated' }}</dd></div><div><dt>Measurement appraisal</dt><dd>{{ scenario.attestation.measurementStatus || 'Not evaluated' }}</dd></div><div><dt>Observed</dt><dd>{{ showObserved(scenario.attestation.timestamp) ? scenario.attestation.timestamp : (scenario.attestation.timestamp || 'Not evaluated') }}</dd></div><div><dt>Freshness</dt><dd>{{ showObserved(scenario.attestation.timestamp) ? '\u2264 60 seconds \xB7 Sample value' : 'Not evaluated' }}</dd></div></dl></article>
            <article class="data-card"><div class="card-head"><span class="card-tag">{{ runState?.adapterMode === 'token' ? 'Participant connection metadata' : 'Fixture connection metadata' }}</span><span class="status-pill" :class="statusClass(scenario.connection.status)">{{ scenario.connection.status }}</span></div><h3>{{ scenario.connection.protocol }}</h3><dl><div><dt>Encryption</dt><dd>{{ scenario.connection.encryption }}</dd></div><div><dt>Endpoint</dt><dd>{{ scenario.connection.endpoint }}</dd></div><div><dt>Observed transport</dt><dd>{{ runState?.transport || 'fixture' }}</dd></div><div><dt>Claim</dt><dd>{{ runState?.adapterMode === 'token' ? 'Application response only; security internals not returned' : 'Fixture information only' }}</dd></div></dl></article>
          </section>

          <section v-if="isStarted && runState?.adapterMode !== 'token'" v-show="activeView === 'journey'" class="inspection-grid" aria-label="Policy inspection">
            <article class="inspection-card"><div class="section-heading small-heading"><div><span class="section-kicker">Policy checks</span><h2>Control decisions</h2></div><span class="sample-chip">Sample</span></div><ul class="check-list"><li v-for="check in scenario.checks" :key="check.label"><span class="check-marker" :class="statusClass(check.status)"></span><div><strong>{{ check.label }}</strong><p>{{ check.detail }}</p></div><span class="status-pill" :class="statusClass(check.status)">{{ check.status }}</span></li></ul></article>
            <article class="inspection-card"><div class="section-heading small-heading"><div><span class="section-kicker">Measurements</span><h2>Expected vs observed</h2></div></div><div class="measurement-table" role="table" aria-label="Sample runtime measurements"><div class="measurement-row measurement-header" role="row"><span>Control</span><span>Expected</span><span>Observed</span><span>Result</span></div><div v-for="item in scenario.measurements" :key="item.label" class="measurement-row" role="row"><strong>{{ item.label }}</strong><span>{{ item.expected }}</span><span>{{ item.actual }}</span><span class="status-pill" :class="statusClass(item.status)">{{ item.status }}</span></div></div></article>
          </section>

          <section v-show="activeView === 'configuration'" class="participant-panel" aria-label="TRAIN configuration">
            <h2>TRAIN configuration</h2>
            <p>Public TRAIN data is read from the server. Issuer changes are disabled.</p>
            <div class="draft-actions">
              <button type="button" class="secondary-button" @click="trainCommand('status')" :disabled="trainLoading">Check integration readiness</button>
              <button type="button" class="secondary-button" @click="trainCommand('read')" :disabled="trainLoading">Read trust list</button>
              <button type="button" class="secondary-button" @click="trainCommand('credential')" :disabled="trainLoading">Read credential metadata</button>
            </div>
            <p v-if="trainReadiness" role="status">{{ trainReadiness.configured ? 'Read configured; select an operation to check availability.' : 'Unavailable: TRAIN framework is not configured.' }}</p>
            <p v-if="trainLoading" role="status">TRAIN request pending…</p>
            <p v-if="trainStatusError" role="alert">{{ trainStatusError }}</p>
            <p v-if="trainStale" role="status">Last observed trust list (not current).</p>
            <div v-if="trainSaved"><h3>Published trust list · Read from TRAIN</h3><pre>{{ JSON.stringify(trainSaved, null, 2) }}</pre></div>
            <div v-if="trainCredential"><h3>Retrieved credential metadata</h3><p>Retrieval does not establish signature validation or end-to-end trust.</p><dl><div v-for="(value,key) in trainCredential" :key="key"><dt>{{ key }}</dt><dd>{{ value }}</dd></div></dl></div>
            <p>Issuer changes are unavailable until the approved IF-06 workflow is published.</p>
          </section>
          <section v-show="activeView === 'configuration'" id="configuration-heading" class="configuration-section" aria-labelledby="configuration-title">
            <div class="section-heading"><div><span class="section-kicker">Demonstrator configuration</span><h2 id="configuration-title">{{ governedConfig ? 'Governed changes' : 'Draft \u2013 Preview Only' }}</h2></div></div>
            <div class="configuration-layout">
              <div class="configuration-grid">
                <label class="config-field"><span>Change type</span><select v-model="draftConfig.kind" @change="changeConfigKind" :disabled="!canOperate"><option value="trust-zone">Trust zone</option><option value="policy-ref">Policy reference</option><option value="measurement">Measurement</option><option value="mock-replacement">Mock replacement</option><option value="protected-resource">Protected resource</option><option value="participant-backend">Participant backend</option><option value="attestation-procedure">Attestation procedure</option><option value="dns-record">DNS record</option></select></label>
                <label class="config-field"><span>Target</span><select v-model="draftConfig.target" :disabled="!canOperate" @change="clearConfigError()"><template v-if="draftConfig.kind === 'trust-zone'"><option value="zone-a">zone-a</option><option value="zone-b">zone-b</option></template><template v-else-if="draftConfig.kind === 'policy-ref'"><option value="guard-a">guard-a</option><option value="guard-b">guard-b</option></template><template v-else-if="draftConfig.kind === 'measurement'"><option value="zone-a-gateway">zone-a-gateway</option><option value="zone-b-gateway">zone-b-gateway</option></template><template v-else-if="draftConfig.kind === 'mock-replacement'"><option value="participant-backend">participant-backend</option><option value="protected-resource">protected-resource</option></template><template v-else-if="draftConfig.kind === 'protected-resource'"><option value="sample-report">sample-report</option></template><template v-else-if="draftConfig.kind === 'participant-backend'"><option value="journey">journey</option></template><template v-else-if="draftConfig.kind === 'attestation-procedure'"><option value="zone-a-zone-b">zone-a-zone-b</option></template><template v-else><option value="zone-a-trust-list">zone-a-trust-list</option></template></select></label>
                <template v-if="draftConfig.kind === 'policy-ref'"><label class="config-field" :class="{ 'field-invalid': configErrors.bundle }"><span>Policy bundle</span><input ref="policyBundle" v-model="draftConfig.bundle" @input="clearConfigError('bundle')" type="text" maxlength="200" :disabled="!canOperate" :aria-invalid="!!configErrors.bundle" :aria-describedby="configErrors.bundle ? 'policy-bundle-error' : null" /><small v-if="configErrors.bundle" id="policy-bundle-error" class="field-error" role="alert">{{ configErrors.bundle }}</small></label><label class="config-field" :class="{ 'field-invalid': configErrors.revision }"><span>Policy revision</span><input ref="policyRevision" v-model="draftConfig.revision" @input="clearConfigError('revision')" type="text" maxlength="200" :disabled="!canOperate" :aria-invalid="!!configErrors.revision" :aria-describedby="configErrors.revision ? 'policy-revision-error' : null" /><small v-if="configErrors.revision" id="policy-revision-error" class="field-error" role="alert">{{ configErrors.revision }}</small></label><p>Registry verification is unavailable. A preview does not confirm that this bundle and revision exist.</p></template>
                <label v-if="draftConfig.kind === 'measurement'" class="config-field" :class="{ 'field-invalid': configErrors.digest }"><span>Measurement digest</span><input ref="measurementDigest" v-model="draftConfig.digest" @input="clearConfigError('digest')" type="text" placeholder="sha256:&lt;64 hex characters&gt;" maxlength="71" :disabled="!canOperate" :aria-invalid="!!configErrors.digest" :aria-describedby="configErrors.digest ? 'measurement-digest-help measurement-digest-error' : 'measurement-digest-help'" /><small id="measurement-digest-help">sha256 followed by a colon and 64 hexadecimal characters</small><small v-if="configErrors.digest" id="measurement-digest-error" class="field-error" role="alert">{{ configErrors.digest }}</small></label>
                <label v-if="draftConfig.kind === 'mock-replacement'" class="config-field"><span>Adapter</span><select v-model="draftConfig.adapter" @change="clearConfigError()" :disabled="!canOperate"><option value="mock">mock</option><option value="real" :disabled="!realApproved">{{ realApproved ? 'real · approved service' : 'real · awaiting approved API' }}</option></select></label>
                <label v-if="draftConfig.kind === 'protected-resource'" class="config-field"><span>Served by</span><select v-model="draftConfig.endpoint" @change="clearConfigError()" :disabled="!canOperate"><option value="resource-a">resource-a</option><option value="resource-b">resource-b</option></select></label>
                <label v-if="draftConfig.kind === 'participant-backend'" class="config-field"><span>Backend</span><select v-model="draftConfig.backend" @change="clearConfigError()" :disabled="!canOperate"><option value="participant-a">participant-a</option><option value="participant-b">participant-b</option></select></label>
                <label v-if="draftConfig.kind === 'attestation-procedure'" class="config-field"><span>Attestation mode</span><select v-model="draftConfig.mode" @change="clearConfigError()" :disabled="!canOperate"><option value="mutual">mutual</option><option value="server-side">server-side</option><option value="client-side">client-side</option></select></label>
                <label v-if="draftConfig.kind === 'dns-record'" class="config-field" :class="{ 'field-invalid': configErrors.uri }"><span>Trust list URI record</span><input ref="dnsUri" v-model="draftConfig.uri" @input="clearConfigError('uri')" type="url" placeholder="https://" maxlength="200" :disabled="!canOperate" :aria-invalid="!!configErrors.uri" :aria-describedby="configErrors.uri ? 'dns-uri-error' : null" /><small v-if="configErrors.uri" id="dns-uri-error" class="field-error" role="alert">{{ configErrors.uri }}</small></label>
              </div>
              <aside class="configuration-safety">
                <span class="card-tag">{{ governedConfig ? 'Review workflow' : 'Local draft control' }}</span>
                <p class="draft-note">Choose a change and preview its payload. Publication requires independent review. Confirm the resulting service state using read-back.</p>
                <p v-if="configError" class="action-error" role="alert">{{ configError }}</p>
                <div class="draft-actions">
                  <button class="secondary-button" type="button" @click="previewDraft" :disabled="!canOperate || configBusy">Preview draft</button>
                  <button v-if="governedConfig" class="primary-button" type="button" @click="governedChange('submit')" :disabled="!canOperate || !draftPreview || configBusy || !!configConfirm">Submit for review</button>
                  <button v-else class="primary-button interactive" type="button" disabled>Apply live</button>
                </div>
                <dl v-if="draftPreview" class="draft-preview" aria-live="polite"><div v-for="(value, key) in draftPreview" :key="key"><dt>{{ key }}</dt><dd>{{ typeof value === 'object' ? JSON.stringify(value) : value || 'Not set' }}</dd></div></dl>
                <section v-if="governedConfig" class="governed-status" aria-labelledby="change-title">
                  <h3 id="change-title">Track a change</h3>
                  <form class="draft-actions" @submit.prevent="governedChange('status')">
                    <label class="config-field"><span>Change ID</span><input v-model="configLookup" maxlength="128" required :disabled="configBusy" @input="configConfirm=''; configNotice=''" /></label>
                    <button class="secondary-button" type="submit" :disabled="configBusy || !configLookup.trim()">Check status</button>
                  </form>
                  <p v-if="configBusy" role="status">Waiting for the review service…</p>
                  <p v-if="configNotice" role="alert" class="action-error">{{ configNotice }}</p>
                  <template v-if="configRecord && configRecord.change.change_id === configLookup.trim()">
                    <p role="status">{{ configProgress }}</p>
                    <dl class="draft-preview">
                      <div><dt>Change</dt><dd>{{ configRecord.change.change_id }}</dd></div>
                      <div><dt>Target</dt><dd>{{ configRecord.change.kind }} · {{ configRecord.change.target }}</dd></div>
                      <div v-if="configRecord.change.pr_url"><dt>Review</dt><dd>{{ configRecord.change.pr_url }}</dd></div>
                      <div v-if="configRecord.change.reason_code"><dt>Reason</dt><dd>{{ configRecord.change.reason_code }}</dd></div>
                      <div v-if="configRecord.reverts"><dt>Reverts</dt><dd>{{ configRecord.reverts }}</dd></div>
                      <div v-if="configRecord.receipt"><dt>Published revision</dt><dd>{{ configRecord.receipt.revision }} · {{ configRecord.receipt.observedAt }}</dd></div>
                      <div v-if="configRecord.readBack"><dt>Read-back</dt><dd>{{ configRecord.readBack.matched === true ? 'Matched' : 'Unconfirmed' }} · {{ configRecord.readBack.observedAt }}</dd></div>
                    </dl>
                    <button v-if="canRevert" type="button" class="secondary-button" @click="governedChange('revert')" :disabled="!!configConfirm">Request revert</button>
                  </template>
                  <div v-if="configConfirm" class="confirmation" role="group" aria-labelledby="approve-change">
                    <p role="status" id="approve-change">{{ configConfirm === 'submit' ? 'Send the previewed change for independent review?' : 'Open a separate review to reverse the verified change?' }}</p>
                    <div class="draft-actions">
                      <button class="secondary-button" type="button" @click="configConfirm=''">Cancel</button>
                      <button class="primary-button" type="button" @click="governedChange(configConfirm)" :disabled="!canOperate || configBusy">{{ configConfirm === 'submit' ? 'Confirm submission' : 'Confirm revert request' }}</button>
                    </div>
                  </div>
                </section>
                <label class="sample-toggle"><input v-model="showSampleMetadata" type="checkbox" aria-label="Show sample metadata" /><span><strong>Show sample metadata</strong><small>Displays local run identifiers and source labels. This does not change policy or security behavior.</small></span></label>
                <div v-if="!governedConfig" id="config-lock-note" class="lock-note"><shell-icon name="lock" /><p><strong>Live apply is unavailable.</strong> Previewing a draft leaves the service configuration unchanged.</p></div>
              </aside>
            </div>
          </section>

          <section v-show="activeView === 'evidence'" id="evidence-heading" class="evidence-section" aria-labelledby="evidence-title">
            <div class="section-heading"><div><span class="section-kicker">Run evidence</span><h2 id="evidence-title">Messages and decision record</h2></div></div>
            <div class="evidence-grid">
              <article class="message-log"><div v-if="!eventMessages.length" class="empty-state"><strong>No run evidence yet</strong><p>Start the journey to inspect the available messages and decisions.</p></div><ol v-else><li v-for="message in eventMessages" :key="message.at + message.text"><time>{{ message.at }}</time><span class="message-direction" :class="statusClass(message.status)">{{ message.direction }}</span><p>{{ message.text }}</p></li></ol></article>
              <aside class="decision-record"><span class="card-tag">Decision record</span><h3>{{ isComplete ? scenario.outcome : (isServicePending ? 'Participant response pending' : 'Decision pending') }}</h3><dl><div><dt>Run ID</dt><dd>{{ runState?.runId || '\u2014' }}</dd></div><div><dt>Adapter</dt><dd>{{ adapterMode }}</dd></div><div><dt>Transport</dt><dd>{{ transport }}</dd></div><div><dt>Security evidence</dt><dd>{{ runState?.adapterMode === 'token' ? 'Participant token response; guard/trust details not independently observed' : 'Fixture-only' }}</dd></div><div v-if="runState?.serviceRequest"><dt>Application response</dt><dd>{{ runState?.adapterMode === 'token' ? 'Participant token path' : 'Participant sample' }}</dd></div><div><dt>Participant profile</dt><dd>{{ profile }}</dd></div><div><dt>Correlation ID</dt><dd>{{ runState?.correlationId || "\u2014" }}</dd></div><div v-if="runState?.variant"><dt>Variant</dt><dd>{{ runState.variant }}</dd></div><div><dt>Security scenario</dt><dd>{{ scenario.scenarioLabel || scenario.label }}</dd></div><div><dt>Service scenario</dt><dd>{{ serviceScenarioEvidence }}</dd></div><div><dt>Evidence artifacts</dt><dd>{{ runState?.evidence?.length || 0 }}</dd></div><div><dt>Live audit storage</dt><dd>Unavailable</dd></div></dl><div v-if="runState?.fixtureResource?.report" class="service-report"><span>Fixture-only resource payload</span><strong>{{ runState.fixtureResource.report.title }}</strong><p>{{ runState.fixtureResource.report.content }}</p><code>{{ runState.fixtureResource.report.id }}</code></div><div v-if="runState?.serviceRequest?.safeData?.report" class="service-report"><span>{{ runState?.adapterMode === 'token' ? 'Token-mode report' : 'Participant sample report · Not live authorization' }}</span><strong>{{ runState.serviceRequest.safeData.report.title }}</strong><p>{{ runState.serviceRequest.safeData.report.content }}</p><code>{{ runState.serviceRequest.safeData.report.id }}</code></div><div v-if="runState?.serviceRequest?.safeData?.summary" class="service-report"><span>Token-mode summary</span><strong>{{ runState.serviceRequest.safeData.summary.title }}</strong><p>{{ runState.serviceRequest.safeData.summary.summary }}</p><code>{{ runState.serviceRequest.safeData.summary.id }}</code></div><p v-if="isComplete" class="decision-reason">{{ scenario.reason }}</p></aside>
            </div>
          </section>
          </div>
        </main>
        <footer><span>FACIS Zero Trust Demonstrator</span></footer>
      </div>
    </div>
  `
      });
      registerComponent({ tag: "welcome-card", component: WelcomeCard });
    }
  });

  // src/components/index.js
  var require_components = __commonJS({
    "src/components/index.js"() {
      var import_welcome_card = __toESM(require_welcome_card());
    }
  });

  // src/main.js
  var require_main = __commonJS({
    "src/main.js"() {
      init_vue();
      init_registry();
      var import_components = __toESM(require_components());
      var root = document.querySelector("#app");
      if (!root) throw new Error("facis mount element #app is missing from src/index.html");
      var app = createApp({ template: "<welcome-card />" });
      for (const entry of getComponents()) app.component(entry.tag, entry.component);
      app.mount(root);
    }
  });
  require_main();
})();
