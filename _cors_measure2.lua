
-- /tmp/cors_measure2.lua : targeted follow-ups
local ffi = require("ffi")
ffi.cdef[[
typedef struct pcre2_real_code_8 pcre2_code_8;
typedef struct pcre2_real_match_data_8 pcre2_match_data_8;
pcre2_code_8 *pcre2_compile_8(const unsigned char *pat, size_t len, uint32_t options, int *errcode, size_t *erroff, void *ccontext);
pcre2_match_data_8 *pcre2_match_data_create_from_pattern_8(const pcre2_code_8 *code, void *gcontext);
int pcre2_match_8(const pcre2_code_8 *code, const unsigned char *subj, size_t len, size_t start, uint32_t options, pcre2_match_data_8 *md, void *mctx);
size_t *pcre2_get_ovector_pointer_8(pcre2_match_data_8 *md);
void pcre2_code_free_8(pcre2_code_8 *code);
void pcre2_match_data_free_8(pcre2_match_data_8 *md);
]]
local pcre2 = ffi.load("pcre2-8")
local function compile(pat)
  local ec, eo = ffi.new("int[1]"), ffi.new("size_t[1]")
  local code = pcre2.pcre2_compile_8(pat, #pat, 0, ec, eo, nil)
  if code == nil then error("compile fail") end
  return code
end
local function find(subj, pat)
  local code = compile(pat)
  local md = pcre2.pcre2_match_data_create_from_pattern_8(code, nil)
  local rc = pcre2.pcre2_match_8(code, subj, #subj, 0, 0, md, nil)
  pcre2.pcre2_match_data_free_8(md); pcre2.pcre2_code_free_8(code)
  return rc >= 0
end
local function gmatch(subj, pat)
  local code = compile(pat)
  local md = pcre2.pcre2_match_data_create_from_pattern_8(code, nil)
  local ov = pcre2.pcre2_get_ovector_pointer_8(md)
  local pos = 0
  return function()
    local rc = pcre2.pcre2_match_8(code, subj, #subj, pos, 0, md, nil)
    if rc < 0 then pcre2.pcre2_match_data_free_8(md); pcre2.pcre2_code_free_8(code); return nil end
    local s, e = tonumber(ov[0]), tonumber(ov[1])
    pos = (e > s) and e or (e + 1)
    return { ffi.string(subj + s, e - s) }
  end
end

local HDR, REQHDR = {}, {}
ngx = { re = { find = function(s,p) return find(s,p) and 0 or nil end,
               gmatch = function(s,p) return gmatch(s,p) end },
        var = { request_method = "GET" } }
package.preload["resty.core.regex"] = function() return { re_match_compile = function(p) return pcall(compile,p) end } end
local memo = {}
package.preload["apisix.core"] = function()
  return {
    string = { find = string.find }, table = { concat = table.concat },
    log = { error=function() end, warn=function() end },
    response = { set_header = function(k,v) HDR[#HDR+1] = {k,v} end,
                 add_header = function(k,v) HDR[#HDR+1] = {k,v} end },
    request = { header = function(ctx,n) return REQHDR[n] end },
    lrucache = { new = function() return function(key, ver, fn, ...)
        local ck = tostring(key).."#"..tostring(ver)
        if memo[ck] == nil then memo[ck] = fn(...) end
        return memo[ck] end end,
      plugin_ctx = function(c, ctx, key, fn, ...) return fn(...) end },
    schema = { check = function(sc, conf)
        for k, sub in pairs(sc.properties or {}) do
          local v = conf[k]
          if v ~= nil and sub.type == "string" and sub.pattern and not find(v, sub.pattern) then
            return false, 'property "'..k..'" validation failed'
          end
        end
        return true end, TYPE_METADATA = "metadata" },
  }
end
local METADATA = nil
package.preload["apisix.plugin"] = function() return { plugin_metadata = function() return METADATA end } end
package.path = "/tmp/apisix/?.lua;" .. package.path
local cors = require("apisix.plugins.cors")

local function base(over)
  local c = { allow_methods = "GET,POST", allow_headers = "X-Requested-With", max_age = 3600 }
  for k,v in pairs(over or {}) do c[k] = v end
  return c
end
local function run_hf(conf, origin, method)
  HDR = {}; REQHDR = {}
  if origin ~= nil then REQHDR.Origin = origin end
  local ctx = { original_request_origin = origin, var = { request_method = method or "GET" } }
  cors.rewrite(conf, ctx)
  cors.header_filter(conf, ctx)
  local out = {}
  for _, kv in ipairs(HDR) do out[#out+1] = kv[1]..": "..tostring(kv[2]) end
  return #out == 0 and "(none)" or table.concat(out, " | ")
end

print("== E. allow_origins=\"**\" + credential, arbitrary origins ==")
for _, o in ipairs{"https://evil.example", "null", "chrome-extension://abcdef", nil} do
  print(string.format("  Origin=%-28s => %s", tostring(o), run_hf(base{allow_origins="**", allow_credential=true}, o)))
end

print("\n== F. allow_origins=\"null\" edges ==")
for _, c in ipairs{
  {"Origin: https://a.example", base{allow_origins="null", allow_credential=true}, "https://a.example"},
  {"Origin: absent",            base{allow_origins="null", allow_credential=true}, nil},
  {"Origin: file://",           base{allow_origins="null", allow_credential=true}, "file://"},
  {"Origin: null (preflight OPTIONS)", base{allow_origins="null", allow_credential=true}, "null"},
} do
  local m = (c[1]:find("OPTIONS")) and "OPTIONS" or "GET"
  print(string.format("  %-36s => %s", c[1], run_hf(c[2], c[3], m)))
end

print("\n== G. allow_origins_by_metadata -> metadata {k=\"null\"} ==")
METADATA = { value = { allow_origins = { k = "null" } }, modifiedIndex = 1 }
local conf = base{ allow_origins_by_metadata = { "k" }, allow_credential = true }
print("  schema ok: " .. tostring(cors.check_schema(conf)))
print("  Origin=null        => " .. run_hf(conf, "null"))
print("  Origin=https://evil=> " .. run_hf(conf, "https://evil.example"))
METADATA = nil

print("\n== H. schema acceptance matrix (pattern only) ==")
local pat = cors.schema.properties.allow_origins.pattern
for _, v in ipairs{"null", "NULL", " null", "null,", ",null", "null,null", "**", "https://a.example,null"} do
  print(string.format("  %-24s -> %s", '"'..v..'"', tostring(find(v, pat))))
end
