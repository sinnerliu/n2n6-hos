#include "napi/native_api.h"
#include "n2n_runner.h"

#include <chrono>
#include <condition_variable>
#include <cstring>
#include <mutex>
#include <string>

static napi_threadsafe_function g_tsfn_protect = nullptr;
static napi_threadsafe_function g_tsfn_log = nullptr;
static napi_threadsafe_function g_tsfn_state = nullptr;

struct ProtectReq {
    int fd;
    bool done;
    bool ok;
    std::mutex mtx;
    std::condition_variable cv;
};

struct LogPayload {
    int level;
    std::string msg;
};

struct StatePayload {
    std::string state;
    std::string detail;
};

static std::string GetStringProp(napi_env env, napi_value obj, const char *key, const std::string &def = "") {
    bool has = false;
    if (napi_has_named_property(env, obj, key, &has) != napi_ok || !has) {
        return def;
    }
    napi_value val;
    if (napi_get_named_property(env, obj, key, &val) != napi_ok) {
        return def;
    }
    napi_valuetype type;
    if (napi_typeof(env, val, &type) != napi_ok || type != napi_string) {
        return def;
    }
    size_t len = 0;
    napi_get_value_string_utf8(env, val, nullptr, 0, &len);
    std::string out(len, '\0');
    napi_get_value_string_utf8(env, val, &out[0], len + 1, &len);
    return out;
}

static int GetIntProp(napi_env env, napi_value obj, const char *key, int def = 0) {
    bool has = false;
    if (napi_has_named_property(env, obj, key, &has) != napi_ok || !has) {
        return def;
    }
    napi_value val;
    if (napi_get_named_property(env, obj, key, &val) != napi_ok) {
        return def;
    }
    napi_valuetype type;
    if (napi_typeof(env, val, &type) != napi_ok || type != napi_number) {
        return def;
    }
    int32_t out = def;
    napi_get_value_int32(env, val, &out);
    return out;
}

static bool GetBoolProp(napi_env env, napi_value obj, const char *key, bool def = false) {
    bool has = false;
    if (napi_has_named_property(env, obj, key, &has) != napi_ok || !has) {
        return def;
    }
    napi_value val;
    if (napi_get_named_property(env, obj, key, &val) != napi_ok) {
        return def;
    }
    napi_valuetype type;
    if (napi_typeof(env, val, &type) != napi_ok || type != napi_boolean) {
        return def;
    }
    bool out = def;
    napi_get_value_bool(env, val, &out);
    return out;
}

static void CopyStr(char *dst, size_t dst_size, const std::string &src) {
    if (!dst || dst_size == 0) return;
    std::strncpy(dst, src.c_str(), dst_size - 1);
    dst[dst_size - 1] = '\0';
}

static void CallJsProtect(napi_env env, napi_value js_cb, void *context, void *data) {
    (void)context;
    auto *req = static_cast<ProtectReq *>(data);
    bool ok = false;
    if (env && js_cb && req) {
        napi_value arg;
        napi_create_int32(env, req->fd, &arg);
        napi_value ret;
        if (napi_call_function(env, nullptr, js_cb, 1, &arg, &ret) == napi_ok) {
            napi_valuetype t;
            if (napi_typeof(env, ret, &t) == napi_ok && t == napi_boolean) {
                napi_get_value_bool(env, ret, &ok);
            } else {
                ok = true;
            }
        }
    }
    if (req) {
        std::lock_guard<std::mutex> lk(req->mtx);
        req->ok = ok;
        req->done = true;
        req->cv.notify_one();
    }
}

static void CallJsLog(napi_env env, napi_value js_cb, void *context, void *data) {
    (void)context;
    auto *p = static_cast<LogPayload *>(data);
    if (env && js_cb && p) {
        napi_value args[2];
        napi_create_int32(env, p->level, &args[0]);
        napi_create_string_utf8(env, p->msg.c_str(), p->msg.size(), &args[1]);
        napi_call_function(env, nullptr, js_cb, 2, args, nullptr);
    }
    delete p;
}

static void CallJsState(napi_env env, napi_value js_cb, void *context, void *data) {
    (void)context;
    auto *p = static_cast<StatePayload *>(data);
    if (env && js_cb && p) {
        napi_value args[2];
        napi_create_string_utf8(env, p->state.c_str(), p->state.size(), &args[0]);
        napi_create_string_utf8(env, p->detail.c_str(), p->detail.size(), &args[1]);
        napi_call_function(env, nullptr, js_cb, 2, args, nullptr);
    }
    delete p;
}

static int NativeProtectCb(int fd) {
    if (!g_tsfn_protect) {
        return 1;
    }
    ProtectReq req;
    req.fd = fd;
    req.done = false;
    req.ok = false;
    if (napi_call_threadsafe_function(g_tsfn_protect, &req, napi_tsfn_blocking) != napi_ok) {
        return 0;
    }
    std::unique_lock<std::mutex> lk(req.mtx);
    req.cv.wait_for(lk, std::chrono::seconds(2), [&req]() { return req.done; });
    return req.ok ? 1 : 0;
}

static void NativeLogCb(int level, const char *msg) {
    if (!g_tsfn_log || !msg) {
        return;
    }
    auto *p = new LogPayload{level, msg};
    if (napi_call_threadsafe_function(g_tsfn_log, p, napi_tsfn_nonblocking) != napi_ok) {
        delete p;
    }
}

static void NativeStateCb(const char *state, const char *detail) {
    if (!g_tsfn_state) {
        return;
    }
    auto *p = new StatePayload{state ? state : "", detail ? detail : ""};
    if (napi_call_threadsafe_function(g_tsfn_state, p, napi_tsfn_nonblocking) != napi_ok) {
        delete p;
    }
}

static void ReleaseTsfns() {
    n2n_ohos_set_callbacks(nullptr, nullptr, nullptr);
    if (g_tsfn_protect) {
        napi_release_threadsafe_function(g_tsfn_protect, napi_tsfn_release);
        g_tsfn_protect = nullptr;
    }
    if (g_tsfn_log) {
        napi_release_threadsafe_function(g_tsfn_log, napi_tsfn_release);
        g_tsfn_log = nullptr;
    }
    if (g_tsfn_state) {
        napi_release_threadsafe_function(g_tsfn_state, napi_tsfn_release);
        g_tsfn_state = nullptr;
    }
}

static void CreateOptionalTsfn(napi_env env, napi_value callbacks, const char *name,
                               napi_threadsafe_function_call_js cb,
                               napi_threadsafe_function *out_tsfn) {
    bool has = false;
    if (napi_has_named_property(env, callbacks, name, &has) != napi_ok || !has) {
        return;
    }
    napi_value fn;
    if (napi_get_named_property(env, callbacks, name, &fn) != napi_ok) {
        return;
    }
    napi_valuetype t;
    if (napi_typeof(env, fn, &t) != napi_ok || t != napi_function) {
        return;
    }
    napi_value res_name;
    napi_create_string_utf8(env, name, NAPI_AUTO_LENGTH, &res_name);
    napi_create_threadsafe_function(env, fn, nullptr, res_name, 0, 1,
                                    nullptr, nullptr, nullptr, cb, out_tsfn);
}

static napi_value StartEdge(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value args[3] = {nullptr, nullptr, nullptr};
    napi_get_cb_info(env, info, &argc, args, nullptr, nullptr);

    napi_value ret;
    if (argc < 2) {
        napi_create_int32(env, -1, &ret);
        return ret;
    }

    int32_t tun_fd = -1;
    napi_get_value_int32(env, args[1], &tun_fd);

    n2n_ohos_config_t cfg;
    std::memset(&cfg, 0, sizeof(cfg));
    cfg.tun_fd = tun_fd;
    CopyStr(cfg.community, sizeof(cfg.community), GetStringProp(env, args[0], "community"));
    CopyStr(cfg.key, sizeof(cfg.key), GetStringProp(env, args[0], "key"));
    CopyStr(cfg.cipher, sizeof(cfg.cipher), GetStringProp(env, args[0], "cipher", "aes"));
    CopyStr(cfg.supernode, sizeof(cfg.supernode), GetStringProp(env, args[0], "supernode"));
    CopyStr(cfg.supernode2, sizeof(cfg.supernode2), GetStringProp(env, args[0], "supernode2"));
    CopyStr(cfg.ipv4, sizeof(cfg.ipv4), GetStringProp(env, args[0], "ipv4"));
    CopyStr(cfg.ipv6, sizeof(cfg.ipv6), GetStringProp(env, args[0], "ipv6"));
    CopyStr(cfg.default_gw4, sizeof(cfg.default_gw4), GetStringProp(env, args[0], "defaultGateway"));
    CopyStr(cfg.default_gw6, sizeof(cfg.default_gw6), GetStringProp(env, args[0], "defaultGateway6"));
    CopyStr(cfg.routes, sizeof(cfg.routes), GetStringProp(env, args[0], "routes"));
    CopyStr(cfg.mac, sizeof(cfg.mac), GetStringProp(env, args[0], "mac"));
    cfg.ip_family = GetIntProp(env, args[0], "ipFamily", 0);
    cfg.local_port = GetIntProp(env, args[0], "localPort", 0);
    cfg.trace_level = GetIntProp(env, args[0], "traceLevel", 2);
    cfg.mtu = GetIntProp(env, args[0], "mtu", 1380);
    cfg.enable_multicast = GetBoolProp(env, args[0], "enableMulticast", false) ? 1 : 0;
    cfg.enable_compress = GetBoolProp(env, args[0], "enableCompress", false) ? 1 : 0;
    cfg.enable_routing = GetBoolProp(env, args[0], "enableRouting", false) ? 1 : 0;
    cfg.header_encryption = GetBoolProp(env, args[0], "headerEncryption", false) ? 1 : 0;
    CopyStr(cfg.token, sizeof(cfg.token), GetStringProp(env, args[0], "token"));
    cfg.enable_ws = GetBoolProp(env, args[0], "enableWebSocket", false) ? 1 : 0;
    cfg.enable_gaming = GetBoolProp(env, args[0], "enableGamingMode", false) ? 1 : 0;
    cfg.relay_stance = GetIntProp(env, args[0], "relayStance", 1);

    ReleaseTsfns();
    if (argc >= 3) {
        napi_valuetype cb_type;
        if (napi_typeof(env, args[2], &cb_type) == napi_ok && cb_type == napi_object) {
            CreateOptionalTsfn(env, args[2], "onProtectFd", CallJsProtect, &g_tsfn_protect);
            CreateOptionalTsfn(env, args[2], "onLog", CallJsLog, &g_tsfn_log);
            CreateOptionalTsfn(env, args[2], "onStateChange", CallJsState, &g_tsfn_state);
        }
    }

    n2n_ohos_set_callbacks(
        g_tsfn_protect ? NativeProtectCb : nullptr,
        g_tsfn_log ? NativeLogCb : nullptr,
        g_tsfn_state ? NativeStateCb : nullptr
    );

    int rc = n2n_ohos_start(&cfg);
    napi_create_int32(env, rc, &ret);
    return ret;
}

static napi_value StopEdge(napi_env env, napi_callback_info info) {
    (void)info;
    n2n_ohos_stop();
    ReleaseTsfns();
    napi_value undef;
    napi_get_undefined(env, &undef);
    return undef;
}

static napi_value IsRunning(napi_env env, napi_callback_info info) {
    (void)info;
    napi_value ret;
    napi_get_boolean(env, n2n_ohos_is_running() != 0, &ret);
    return ret;
}

static napi_value GetStats(napi_env env, napi_callback_info info) {
    (void)info;
    n2n_ohos_stats_t s;
    n2n_ohos_get_stats(&s);

    napi_value obj;
    napi_create_object(env, &obj);

    napi_value v;
    napi_create_int64(env, static_cast<int64_t>(s.tx_bytes), &v);
    napi_set_named_property(env, obj, "txBytes", v);
    napi_create_int64(env, static_cast<int64_t>(s.rx_bytes), &v);
    napi_set_named_property(env, obj, "rxBytes", v);
    napi_create_int64(env, static_cast<int64_t>(s.tx_packets), &v);
    napi_set_named_property(env, obj, "txPackets", v);
    napi_create_int64(env, static_cast<int64_t>(s.rx_packets), &v);
    napi_set_named_property(env, obj, "rxPackets", v);
    return obj;
}

static napi_value QueryMgmt(napi_env env, napi_callback_info info) {
    (void)info;
    char buf[16384];
    int len = n2n_ohos_query_mgmt(buf, sizeof(buf));
    napi_value out;
    if (len > 0) {
        napi_create_string_utf8(env, buf, static_cast<size_t>(len), &out);
    } else {
        napi_create_string_utf8(env, "", 0, &out);
    }
    return out;
}

EXTERN_C_START
static napi_value Init(napi_env env, napi_value exports) {
    napi_property_descriptor desc[] = {
        {"startEdge", nullptr, StartEdge, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"stopEdge", nullptr, StopEdge, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"isRunning", nullptr, IsRunning, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"getStats", nullptr, GetStats, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"queryMgmt", nullptr, QueryMgmt, nullptr, nullptr, nullptr, napi_default, nullptr},
    };
    napi_define_properties(env, exports, sizeof(desc) / sizeof(desc[0]), desc);
    return exports;
}
EXTERN_C_END

static napi_module n2nV26Module = {
    .nm_version = 1,
    .nm_flags = 0,
    .nm_filename = nullptr,
    .nm_register_func = Init,
    .nm_modname = "n2n_v26",
    .nm_priv = nullptr,
    .reserved = {0},
};

extern "C" __attribute__((constructor)) void RegisterN2nV26Module(void) {
    napi_module_register(&n2nV26Module);
}
