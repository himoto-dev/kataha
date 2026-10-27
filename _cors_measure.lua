-- /tmp/cors_measure.lua : measure APISIX cors.lua origins predicate
local ffi = require("ffi")

ffi.cdef[[
typedef struct pcre2_real_code_8 pcre2_code_8;
typedef struct pcre2_real_match_data_8 pcre2_match_data_8;
pcre2_code_8 *pcre2_compile_8(const unsigned char *pat, size_t len, uint32_t options, int *errcode, size_t *erroff, void *ccontext);
pcre2_match_data_8 *pcre2_match_data_create_from_pattern_8(const pcre2_code_8 *code, void *gcontext);
int pcre2_match_8(const pcre2_code_8 *code, const unsigned char *subj, size_t len, size_t start, uint32_t options, pcre2_match_data_8 *md, void *mctx);
int pcre2_get_error_message_8(int errcode, unsigned char *buf, size_t buflen);
size_t *pcre2_get_ovector_pointer_8(pcre2_match_data_8 *md);
void pcre2_code_free_8(pcre2_code_8 *code);
void pcre2_match_data_free_8(pcre2_match_data_8 *md);
]]
local pcre2 = ffi.load("pcre2-8")

local function compile(pat)
  local ec, eo = ffi.new("int[1]"), ffi.new("size_t[1]")
  local code = pcre2.pcre2_compile_8(pat, #pat, 0, ec, eo, nil)
  if code == nil then
    local buf = ffi.new("unsigned char[256]")
    pcre2.pcre2_get_error_message_8(ec[0], buf, 256)
    error("pcre2 compile failed: " .. ffi.string(buf))
  end
  return code
end

-- unanchored pcre2_match, i.e. the same call rex_pcre2.find / ngx.re.find makes
local function find(subj, pat)
  local code = compile(pat)
  local md = pcre2.pcre2_match_data_create_from_pattern_8(code, nil)
  local rc = pcre2.pcre2_match_8(code, subj, #subj, 0, 0, md, nil)
  pcre2.pcre2_match_data_free_8(md)
  pcre2.pcre2_code_free_8(code)
  return rc >= 0
end

local function gmatch(subj, pat)
  local code = compile(pat)
  local md = pcre2.pcre2_match_data_create_from_pattern_8(code, nil)
  local ov = pcre2.pcre2_get_ovector_pointer_8(md)
  local pos = 0
  return function()
    local rc = pcre2.pcre2_match_8(code, subj, #subj, pos, 0, md, nil)
    if rc < 0 then
      pcre2.pcre2_match_data_free_8(md); pcre2.pcre2_code_free_8(code)
      return nil
    end
    local s, e = ov[0], ov[1]
    pos = (e > s) and e or (e + 1)
    return { ffi.string(subj + s, e - s) }
  end
end

-- ---- stubs -------------------------------------------------------------
local HDR = {}
local REQHDR = {}
ngx = {
  re = {
    find = function(subj, pat) return find(subj, pat) and 0 or nil end,
    gmatch = function(subj, pat) return gmatch(subj, pat), nil end,
  },
  var = { request_method = "GET" },
}

package.preload["resty.core.regex"] = function()
  return { re_match_compile = function(pat) local ok = pcall(compile, pat); return ok end }
end

local memo = {}
local function lrucache_new()
  return function(key, version, fn, ...)
    local ck = tostring(key) .. "#" .. tostring(version)
    if memo[ck] == nil then memo[ck] = fn(...) end
    return memo[ck]
  end
end

local function schema_check(schema, conf)  -- re-implementation of the jsonschema 'pattern' keyword
  for k, sub in pairs(schema.properties or {}) do
    local v = conf[k]
    if v ~= nil then
      if sub.type == "string" and type(v) == "string" and sub.pattern then
        if not find(v, sub.pattern) then
          return false, "property \"" .. k .. "\" validation failed: string \"" .. v ..
                        "\" did not match pattern \"" .. sub.pattern .. "\""
        end
      end
    end
  end
  return true
end

package.preload["apisix.core"] = function()
  return {
    string = { find = string.find },
    table = { concat = table.concat },
    log = { error = function() end, warn = function() end, info = function() end },
    response = {
      set_header = function(k, v) HDR[#HDR + 1] = { k, v } end,
      add_header = function(k, v) HDR[#HDR + 1] = { k, v } end,
    },
    request = { header = function(ctx, name) return REQHDR[name] end },
    lrucache = { new = lrucache_new, plugin_ctx = function(c, ctx, key, fn, ...) return fn(...) end },
    schema = { check = schema_check, TYPE_METADATA = "metadata" },
  }
end
package.preload["apisix.plugin"] = function()
  return { plugin_metadata = function() return METADATA end }
end

package.path = "/tmp/apisix/?.lua;" .. package.path

-- pristine module (used for schema + check_schema + header_filter behaviour)
local cors = require("apisix.plugins.cors")

-- patched copy exposing the file-local match_origins for direct vectors
local src = assert(io.open("/tmp/apisix/apisix/plugins/cors.lua")):read("*a")
local patched = src:gsub("return _M%s*$", "return _M, match_origins")
local chunk = assert(loadstring(patched, "cors_exposed"))
local cors2, match_origins = chunk()

local pattern = cors.schema.properties.allow_origins.pattern
print("PATTERN: " .. pattern)
print("PATTERN identical to exposed copy: " .. tostring(pattern == cors2.schema.properties.allow_origins.pattern))

local function q(s) if s == nil then return "nil" end return '"' .. s .. '"' end

-- 1. schema acceptance of candidate config strings
print("\n== A. schema pattern vs allow_origins config strings ==")
for _, cfg in ipairs({
  "https://a.example,null",
  "null",
  "null,https://a.example",
  "https://a.example,null,https://b.example",
  "https://a.example,https://b.example",
  "https://a.example",
  "**",
  "*",
  "null\n",
  "",
  "NULL",
}) do
  print(string.format("  %-45s match=%s", q(cfg), tostring(find(cfg, pattern))))
end

-- 2. check_schema (the whole predicate, not just the regex)
print("\n== B. cors.check_schema (schema check + the '*' guard) ==")
local function base(over)
  local c = { allow_methods = "GET,POST", allow_headers = "X-Requested-With", max_age = 3600 }
  for k, v in pairs(over or {}) do c[k] = v end
  return c
end
for _, t in ipairs({
  { name = "allow_origins=\"https://a.example,null\" + credential", conf = base{allow_origins="https://a.example,null", allow_credential=true} },
  { name = "allow_origins=\"null\" + credential",                 conf = base{allow_origins="null", allow_credential=true} },
  { name = "allow_origins=\"null\" no credential",                conf = base{allow_origins="null"} },
  { name = "allow_origins=\"**\" + credential",                   conf = base{allow_origins="**", allow_credential=true} },
  { name = "allow_origins=\"*\" + credential",                    conf = base{allow_origins="*", allow_credential=true} },
  { name = "allow_origins=\"https://a.example\" + credential",    conf = base{allow_origins="https://a.example", allow_credential=true} },
}) do
  local ok, err = cors.check_schema(t.conf)
  print(string.format("  %-48s -> %s %s", t.name, tostring(ok), ok and "" or ("| "..tostring(err))))
end

-- 3. match_origins vectors
print("\n== C. match_origins(req_origin, allow_origins) ==")
for _, v in ipairs({
  { "null", "null" },
  { "null.evil.local", "null" },
  { "https://a.example", "https://a.example" },
  { "", "null" },
  { "NULL", "null" },
  { "null ", "null" },
  { "https://evil.example", "*" },
  { "null", "https://a.example,null" },   -- value the schema would reject
  { "https://a.example", "https://a.example,null" },
}) do
  print(string.format("  req_origin=%-24s allow_origins=%-32s -> %s", q(v[1]), q(v[2]), tostring(match_origins(v[1], v[2]))))
end

-- 4. what headers actually come out
print("\n== D. header_filter -> emitted headers ==")
local function run_hf(conf, origin)
  HDR = {}
  REQHDR = { Origin = origin }
  local ctx = { original_request_origin = origin, var = { request_method = "GET" } }
  cors.header_filter(conf, ctx)
  local out = {}
  for _, kv in ipairs(HDR) do out[#out + 1] = kv[1] .. ": " .. tostring(kv[2]) end
  return #out == 0 and "(no CORS headers)" or table.concat(out, " | ")
end
local cases = {
  { "cfg=\"null\" cred=true   Origin: null",            base{allow_origins="null", allow_credential=true}, "null" },
  { "cfg=\"null\" cred=true   Origin: https://evil.me", base{allow_origins="null", allow_credential=true}, "https://evil.me" },
  { "cfg=\"null\" cred=true   Origin: null.evil.local", base{allow_origins="null", allow_credential=true}, "null.evil.local" },
  { "cfg=\"null\" cred=false  Origin: null",            base{allow_origins="null"}, "null" },
  { "cfg=\"**\"   cred=true   Origin: null",            base{allow_origins="**", allow_credential=true}, "null" },
  { "cfg=\"https://a.example,null\" cred=true Origin: null", base{allow_origins="https://a.example,null", allow_credential=true}, "null" },
  { "cfg=\"https://a.example\" cred=true Origin: https://a.example", base{allow_origins="https://a.example", allow_credential=true}, "https://a.example" },
}
for _, c in ipairs(cases) do
  print(string.format("  %-52s => %s", c[1], run_hf(c[2], c[3])))
end
