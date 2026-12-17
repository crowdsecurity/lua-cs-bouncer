package.path = package.path .. ";./?.lua"

local config = require "plugins.crowdsec.config"
local iputils = require "plugins.crowdsec.iputils"
local http = require "resty.http"
local cjson = require "cjson"
local captcha = require "plugins.crowdsec.captcha"
local flag = require "plugins.crowdsec.flag"
local utils = require "plugins.crowdsec.utils"
local ban = require "plugins.crowdsec.ban"
local challenge = require "plugins.crowdsec.challenge"
local url = require "plugins.crowdsec.url"
local metrics = require "plugins.crowdsec.metrics"
local live = require "plugins.crowdsec.live"
local stream = require "plugins.crowdsec.stream"
local decision_utils = require "plugins.crowdsec.decisions"
local bit

if _VERSION == "Lua 5.1" then bit = require "bit" else bit = require "bit32" end

local runtime = {}

runtime.timer_started = false -- worker wide variable

local csmod = {}

local DENY = "deny"

local APPSEC_API_KEY_HEADER = "x-crowdsec-appsec-api-key"
local APPSEC_IP_HEADER = "x-crowdsec-appsec-ip"
local APPSEC_HOST_HEADER = "x-crowdsec-appsec-host"
local APPSEC_VERB_HEADER = "x-crowdsec-appsec-verb"
local APPSEC_URI_HEADER = "x-crowdsec-appsec-uri"
local APPSEC_USER_AGENT_HEADER = "x-crowdsec-appsec-user-agent"
local APPSEC_TRANSFER_ENCODING_HEADER = "x-crowdsec-appsec-transfer-encoding"
local REMEDIATION_API_KEY_HEADER = 'x-api-key'
local METRICS_PERIOD = 900

local METHODS_WITH_BODY = {
  POST = true,
  PUT = true,
  PATCH = true,
  DELETE = true,
}

-- chunk size used when streaming a file-backed request body to the appsec.
-- same value as lua-resty-http's own default reader chunk: few enough syscalls, small enough allocations.
local BODY_CHUNK_SIZE = 65536

--- only for debug purpose
--- called only from within the nginx configuration file in the CI
function csmod.debug_metrics()
    METRICS_PERIOD = 15
    ngx.log(ngx.DEBUG, "Shortening metrics period to 15 seconds")
end

function csmod.get_mode()
  return runtime.conf["MODE"]
end

--- return the configuration
local function is_bouncer_enabled()
  if ngx.var.crowdsec_disable_bouncer == "1" then
    return false
  end
  if ngx.var.crowdsec_enable_bouncer == "1" then
    return true
  end
  if runtime.conf["ENABLED"] == "true"  then --- this one is a string
    return true
  end

  return false
end

local function is_appsec_enabled()
  if ngx.var.crowdsec_disable_appsec == "1" then
    return false
  end
  if ngx.var.crowdsec_enable_appsec == "1" then
    return true
  end
  if runtime.conf["APPSEC_ENABLED"] then --- this one is truly a boolean
    return true
  end

  return false
end

local function is_always_send_to_appsec()
  if ngx.var.crowdsec_always_send_to_appsec == "1" then
    return true
  end
  if runtime.conf["ALWAYS_SEND_TO_APPSEC"] then --- this one is truly a boolean
    return true
  end

  return false
end

--- init function
-- init function called by nginx in init_by_lua_block
-- @param configFile path to the configuration file
-- @param userAgent the user agent of the bouncer
-- @return boolean: true if the init is successful, false otherwise
function csmod.init(configFile, userAgent)
  local conf, err = config.loadConfig(configFile, true)
  if conf == nil then
    return nil, err
  end
  local localConf, _ = config.loadConfig(configFile .. ".local", false)
  if localConf ~= nil then
    for k, v in pairs(localConf) do
      conf[k] = v
    end
  end
  runtime.conf = conf
  runtime.userAgent = userAgent
  runtime.cache = ngx.shared.crowdsec_cache
  runtime.fallback = runtime.conf["FALLBACK_REMEDIATION"]

  if runtime.conf["ENABLED"] == "false" then
    return "Disabled", nil
  end

  if runtime.conf["REDIRECT_LOCATION"] == "/" then
    ngx.log(ngx.ERR, "redirect location is set to '/' this will lead into infinite redirection")
  end

  local captcha_ok = true
  local err = captcha.New(runtime.conf["SITE_KEY"], runtime.conf["SECRET_KEY"], runtime.conf["CAPTCHA_TEMPLATE_PATH"], runtime.conf["CAPTCHA_PROVIDER"], runtime.conf["CAPTCHA_RET_CODE"])
  if err ~= nil then
    ngx.log(ngx.ERR, "error loading captcha plugin: " .. err)
    captcha_ok = false
  end
  local succ, err, forcible = runtime.cache:set("captcha_ok", captcha_ok)
  if not succ then
    ngx.log(ngx.ERR, "failed to add captcha state key in cache: "..err)
  end
  if forcible then
    ngx.log(ngx.ERR, "Lua shared dict (crowdsec cache) is full, please increase dict size in config")
  end


  local err = ban.new(runtime.conf["BAN_TEMPLATE_PATH"], runtime.conf["REDIRECT_LOCATION"], runtime.conf["RET_CODE"], runtime.conf["APPSEC_TEMPLATE_PATH"])
  if err ~= nil then
    ngx.log(ngx.ERR, "error loading ban plugins: " .. err)
  end

  if runtime.conf["REDIRECT_LOCATION"] ~= "" then
    table.insert(runtime.conf["EXCLUDE_LOCATION"], runtime.conf["REDIRECT_LOCATION"])
  end

  if runtime.conf["SSL_VERIFY"] == "false" then
    runtime.conf["SSL_VERIFY"] = false
  else
    runtime.conf["SSL_VERIFY"] = true
  end

  if runtime.conf["USE_TLS_AUTH"] == "true" then
    runtime.conf["USE_TLS_AUTH"] = true
  else
    runtime.conf["USE_TLS_AUTH"] = false
  end

  -- Parse TLS certificates and keys if mTLS authentication is enabled
  if runtime.conf["USE_TLS_AUTH"] then
    local ssl = require "ngx.ssl"

    -- Parse client certificate
    if runtime.conf["TLS_CLIENT_CERT"] ~= "" then
      local cert_file, err = io.open(runtime.conf["TLS_CLIENT_CERT"], "r")
      if not cert_file then
        ngx.log(ngx.ERR, "Failed to open client certificate file: " .. (err or "unknown error"))
        return nil, "Failed to open client certificate file: " .. (err or "unknown error")
      end
      local cert_data = cert_file:read("*all")
      cert_file:close()
      local cert, err = ssl.parse_pem_cert(cert_data)
      if not cert then
        ngx.log(ngx.ERR, "Failed to parse client certificate: " .. (err or "unknown error"))
        return nil, "Failed to parse client certificate: " .. (err or "unknown error")
      end
      runtime.conf["TLS_CLIENT_CERT_PARSED"] = cert
      ngx.log(ngx.INFO, "Successfully parsed TLS client certificate")
    else
      ngx.log(ngx.ERR, "TLS_CLIENT_CERT path is required when USE_TLS_AUTH is enabled")
      return nil, "TLS_CLIENT_CERT path is required when USE_TLS_AUTH is enabled"
    end

    -- Parse client private key
    if runtime.conf["TLS_CLIENT_KEY"] ~= "" then
      local key_file, err = io.open(runtime.conf["TLS_CLIENT_KEY"], "r")
      if not key_file then
        ngx.log(ngx.ERR, "Failed to open client private key: " .. (err or "unknown error"))
        return nil, "Failed to open client private key: " .. (err or "unknown error")
      end
      local key_data = key_file:read("*all")
      key_file:close()
      local key, err = ssl.parse_pem_priv_key(key_data)
      if not key then
        ngx.log(ngx.ERR, "Failed to parse client private key: " .. (err or "unknown error"))
        return nil, "Failed to parse client private key: " .. (err or "unknown error")
      end
      runtime.conf["TLS_CLIENT_KEY_PARSED"] = key
      ngx.log(ngx.INFO, "Successfully parsed TLS client private key")
    else
      ngx.log(ngx.ERR, "TLS_CLIENT_KEY path is required when USE_TLS_AUTH is enabled")
      return nil, "TLS_CLIENT_KEY path is required when USE_TLS_AUTH is enabled"
    end
  end

  local succ, err, forcible = runtime.cache:set("metrics_startup_time", ngx.time())  -- to make sure we have only one thread sending metrics
  if not succ then
    ngx.log(ngx.ERR, "failed to add metrics_startup_time key in cache: "..err)
  end
  if forcible then
    ngx.log(ngx.ERR, "Lua shared dict (crowdsec cache) is full, please increase dict size in config")
  end
  local succ, err, forcible = runtime.cache:set("metrics_first_run",true) -- to avoid sending metrics before the first period
  if not succ then
    ngx.log(ngx.ERR, "failed to add metrics_first_run key in cache: "..err)
  end
  if forcible then
    ngx.log(ngx.ERR, "Lua shared dict (crowdsec cache) is full, please increase dict size in config")
  end

  if runtime.conf["ALWAYS_SEND_TO_APPSEC"] == "false" then
    runtime.conf["ALWAYS_SEND_TO_APPSEC"] = false
  else
    runtime.conf["ALWAYS_SEND_TO_APPSEC"] = true
  end

  if runtime.conf["APPSEC_DROP_UNREADABLE_BODY"] == "true" then
    runtime.conf["APPSEC_DROP_UNREADABLE_BODY"] = true
  else
    runtime.conf["APPSEC_DROP_UNREADABLE_BODY"] = false
  end

  runtime.conf["APPSEC_ENABLED"] = false

  if runtime.conf["APPSEC_URL"] ~= "" then
    local u = url.parse(runtime.conf["APPSEC_URL"])
    runtime.conf["APPSEC_ENABLED"] = true
    runtime.conf["APPSEC_HOST"] = u.host
    if u.port ~= nil then
      runtime.conf["APPSEC_HOST"] = runtime.conf["APPSEC_HOST"] .. ":" .. u.port
    end
    ngx.log(ngx.ERR, "APPSEC is enabled on '" .. runtime.conf["APPSEC_HOST"] .. "'")
  end


  if runtime.conf["MODE"] == "stream" then
    local succ, err, forcible = runtime.cache:set("startup", true)
    if not succ then
      ngx.log(ngx.ERR, "failed to add startup key in cache: "..err)
    end
    if forcible then
      ngx.log(ngx.ERR, "Lua shared dict (crowdsec cache) is full, please increase dict size in config")
    end
    local succ, err, forcible = runtime.cache:set("first_run", true)
    if not succ then
      ngx.log(ngx.ERR, "failed to add first_run key in cache: "..err)
    end
    if forcible then
      ngx.log(ngx.ERR, "Lua shared dict (crowdsec cache) is full, please increase dict size in config")
    end
  end

  if runtime.conf["API_URL"] == "" and  runtime.conf["APPSEC_URL"] == "" then
    ngx.log(ngx.ERR, "Neither API_URL or APPSEC_URL are defined, remediation component will not do anything")
  end

  if runtime.conf["API_URL"] == "" and  runtime.conf["APPSEC_URL"] ~= "" then
    ngx.log(ngx.ERR, "Only APPSEC_URL is defined, local API decisions will be ignored")
  end



  local tmp =  runtime.conf["API_URL"]:gsub("/+$","")
  if tmp ~= runtime.conf["API_URL"] then
    ngx.log(ngx.DEBUG, "trailing slash in API_URL removed: " .. tmp)
    runtime.conf["API_URL"] = tmp
  end

  if runtime.conf["MODE"] == "live" then
    ngx.log(ngx.INFO, "lua nginx bouncer enabled with live mode")
    live:new()
  else
    ngx.log(ngx.INFO, "lua nginx bouncer enabled with stream mode")
    stream:new()
  end
  return true, nil
end


--- The idea here is to setup the timer that will trigger the metrics sending
--- If first run then just fire the new timer to run the function again in METRICS_PERIOD
--- If not send metrics and run the timer again in METRICS_PERIOD
function csmod.SetupMetrics()
  -- if no API_URL, we don't setup metrics
  if runtime.conf["API_URL"] == "" then
    return
  end

  local function Setup_metrics_timer()
    if ngx.worker.exiting() then
      ngx.log(ngx.INFO, "worker is exiting, not setting up metrics timer")
      return
    end
    local ok, err = ngx.timer.at(METRICS_PERIOD, csmod.SetupMetrics)
    if not ok then
      error("Failed to create the timer: " .. (err or "unknown"))
    else
      ngx.log(ngx.DEBUG, "Metrics timer started in " .. tostring(METRICS_PERIOD) .. " seconds")
    end
  end
  local first_run = runtime.cache:get("metrics_first_run")
  if first_run then
    ngx.log(ngx.DEBUG, "First run for setup metrics ")
    metrics:new(runtime.userAgent)
    runtime.cache:set("metrics_first_run",false)
    Setup_metrics_timer()
    return
  end
  local started = runtime.cache:get("metrics_startup_time")
  if ngx.time() - started >= METRICS_PERIOD then
    if runtime.conf["MODE"] == "stream" then
      stream:refresh_metrics()
    end
    metrics:sendMetrics(
      runtime.conf["API_URL"],
      {['User-Agent']=runtime.userAgent,[REMEDIATION_API_KEY_HEADER]=runtime.conf["API_KEY"],["Content-Type"]="application/json"},
      runtime.conf["SSL_VERIFY"],
      METRICS_PERIOD
    )
    local succ, err, forcible = runtime.cache:set("metrics_startup_time", ngx.time())  -- to make sure we have only one thread sending metrics
    if not succ then
      ngx.log(ngx.ERR, "failed to add metrics_startup_time key in cache: "..err)
    end
    if forcible then
      ngx.log(ngx.ERR, "Lua shared dict (crowdsec cache) is full, please increase dict size in config")
    end
    --
    --TODO rename the cache key
    Setup_metrics_timer()
  end
end




function csmod.validateCaptcha(captcha_res, remote_ip)
  return captcha.Validate(captcha_res, remote_ip)
end


--- whether ngx.req.read_body() can be called on the current request.
--- the body of a HTTP/2 or HTTP/3 request without content-length can't be read when:
---  - lua-nginx-module is 0.10.26: it throws an error for such requests (openresty/lua-nginx-module#2237,
---    reverted in 0.10.27)
---  - it is a gRPC request: the stream can stay open forever, read_body() would block until
---    client_body_timeout and nginx would then drop the request (openresty/lua-nginx-module#2172)
--- @return boolean: false if reading the body would fail or block
local function can_read_body()
  if ngx.req.http_version() < 2 or ngx.var.http_content_length ~= nil then
    return true
  end
  if ngx.config.ngx_lua_version == 10026 then
    return false
  end
  local content_type = ngx.var.http_content_type
  if content_type ~= nil and content_type:sub(1, 16):lower() == "application/grpc" then
    return false
  end
  return true
end

--- read the request body to forward it to the appsec.
--- a body that nginx kept in memory is returned as-is, a body it buffered to a temporary file is
--- returned as an iterator that lua-resty-http pumps chunk by chunk: such a body can be arbitrarily
--- large (client_max_body_size), and reading it at once would blow up the lua heap.
--- @return string|function|nil: the body, an iterator over it, or nil if there's none
--- @return number: number of bytes the appsec should expect, 0 if there's no body
--- @return boolean: true if the request should have a body but we could not read it
--- @return function|nil: cleanup, to call once the appsec request is done
local function get_body()

  if not can_read_body() then
    ngx.log(ngx.DEBUG, "Cannot read the body of a HTTP/2+ request without content-length")
    return nil, 0, METHODS_WITH_BODY[ngx.var.request_method] == true, nil
  end
  ngx.req.read_body()

  local body = ngx.req.get_body_data()
  if body ~= nil then
    return body, #body, false, nil
  end

  -- body did not fit in client_body_buffer_size and nginx buffered it to a temporary file
  local bodyfile = ngx.req.get_body_file()
  if bodyfile == nil then
    return nil, 0, false, nil
  end

  local fh, err = io.open(bodyfile, "rb")
  if fh == nil then
    ngx.log(ngx.ERR, "failed to open request body file " .. bodyfile .. ": " .. (err or "unknown"))
    return nil, 0, false, nil
  end

  -- the file holds the decoded body, so its size is what we have to announce to the appsec,
  -- no matter what the client sent as content-length
  local size = fh:seek("end")
  if size == nil then
    fh:close()
    ngx.log(ngx.ERR, "failed to get the size of request body file " .. bodyfile)
    return nil, 0, false, nil
  end
  fh:seek("set")

  local closed = false
  local close_body = function()
    if not closed then
      closed = true
      fh:close()
    end
  end

  local iterator = function()
    if closed then
      return nil
    end
    local chunk = fh:read(BODY_CHUNK_SIZE)
    if chunk == nil then -- EOF
      close_body()
    end
    return chunk
  end

  return iterator, size, false, close_body
end

function csmod.GetCaptchaBackendKey()
  return captcha.GetCaptchaBackendKey()
end

function csmod.SetupStream()
  local function SetupStreamTimer()
    if ngx.worker.exiting() then
      ngx.log(ngx.INFO, "worker is exiting, not setting up stream timer")
      return
    end
    local last_refresh = stream.cache:get("last_refresh")
    if last_refresh ~= nil then
      if ngx.time() - last_refresh < runtime.conf["UPDATE_FREQUENCY"] then
        ngx.log(ngx.DEBUG, "last refresh was less than " .. runtime.conf["UPDATE_FREQUENCY"] .. " seconds ago, returning")
        local ok, err = ngx.timer.at(runtime.conf["UPDATE_FREQUENCY"], SetupStreamTimer)
        if not ok then
          error("Failed to create the timer: " .. (err or "unknown"))
        end
        return
      end
    end
    local refreshing = stream.cache:get("refreshing")
    if not refreshing then
      local err
      if runtime.conf["USE_TLS_AUTH"] then
        err = stream:stream_query_tls(
          runtime.conf["API_URL"],
          runtime.conf["STREAM_REQUEST_TIMEOUT"],
          runtime.userAgent,
          runtime.conf["SSL_VERIFY"],
          runtime.conf["TLS_CLIENT_CERT_PARSED"],
          runtime.conf["TLS_CLIENT_KEY_PARSED"],
          runtime.conf["BOUNCING_ON_TYPE"],
          runtime.conf["SCENARIOS_CONTAINING"],
          runtime.conf["SCENARIOS_NOT_CONTAINING"]
        )
      else
        err = stream:stream_query_api(
          runtime.conf["API_URL"],
          runtime.conf["STREAM_REQUEST_TIMEOUT"],
          REMEDIATION_API_KEY_HEADER,
          runtime.conf["API_KEY"],
          runtime.userAgent,
          runtime.conf["SSL_VERIFY"],
          runtime.conf["BOUNCING_ON_TYPE"],
          runtime.conf["SCENARIOS_CONTAINING"],
          runtime.conf["SCENARIOS_NOT_CONTAINING"]
        )
      end
      if err ~=nil then
        ngx.log(ngx.ERR, "Failed to query the stream: " .. err)
      end
    end
    local ok, err = ngx.timer.at(runtime.conf["UPDATE_FREQUENCY"], SetupStreamTimer)
    if not ok then
      error("Failed to create the timer: " .. (err or "unknown"))
    end
  end
  -- if it stream mode and startup start timer
  if runtime.conf["API_URL"] == "" then
    return
  end

  ngx.log(ngx.DEBUG, "running timers: " .. tostring(ngx.timer.running_count()) .. " | pending timers: " .. tostring(ngx.timer.pending_count()))
  local refreshing = stream.cache:get("refreshing")

  if refreshing == true and not ngx.worker.exiting() then
    ngx.log(ngx.DEBUG, "another worker is refreshing the data, returning")
    local ok, err = ngx.timer.at(runtime.conf["UPDATE_FREQUENCY"], SetupStreamTimer)
    if not ok then
      error("Failed to create the timer: " .. (err or "unknown"))
    end
    return
  end


  -- This is done once per worker
  ngx.log(ngx.DEBUG, "timer started: " .. tostring(runtime.timer_started) .. " in worker " .. tostring(ngx.worker.id()))
  if not runtime.timer_started and not ngx.worker.exiting() then
    local ok, err
    ok, err = ngx.timer.at(runtime.conf["UPDATE_FREQUENCY"],SetupStreamTimer)
    if not ok then
      return true, nil, "Failed to create the timer: " .. (err or "unknown")
    end
    runtime.timer_started = true
    ngx.log(ngx.DEBUG, "Timer launched")
  end
end

---
--- Allow the IP
--- @param ip the IP to check
--- @return boolean: true if the IP is allowed, false otherwise
--- @return string|nil: the remediation to apply
--- @return string|nil: the error message if any
--- @return number|nil: the id of the winning decision if any
--- @return number|nil: remaining TTL in seconds if any
--- @return string|nil: the origin of the winning decision if any
--- @return string|nil: the scenario of the winning decision if any
function csmod.allowIp(ip)
  if runtime.conf == nil then
    return true, nil, "Configuration is bad, cannot run properly", nil
  end

  if runtime.conf["API_URL"] == "" then
    return true, nil, nil, nil
  end

  local key, ip_version = utils.item_to_string(ip, "ip")
  if key == nil then
    return true, nil, "Check failed '" .. ip .. "' has no valid IP address", nil
  end
  local key_parts = {}
  for i in key.gmatch(key, "([^_]+)") do
    table.insert(key_parts, i)
  end

  metrics:increment("processed", 1,  {ip_type=ip_version})

  local now = ngx.now()
  local key_type = key_parts[1]
  if key_type == "normal" then
    local decision_string, flag_id = runtime.cache:get("decision_cache/" .. key)
    ngx.log(ngx.DEBUG, "[CACHE] Looking for '" .. key .. "' in cache")
    if decision_string ~= nil then
      if decision_string == "none" or flag_id == 1 then
        return true, nil, nil, nil
      end
      local best = decision_utils.get_best_from_cache_value(decision_string, now)
      if best == nil then
        return true, nil, "Failed to parse decision string", nil
      end
      ngx.log(ngx.DEBUG, "'" .. key .. "' is in cache")
      if best.origin ~= nil and best.origin ~= "" then
        metrics:increment("dropped", 1, {ip_type=ip_version, origin=best.origin})
      end
      return flag_id == 1, best.type or "", nil, best.id, nil, best.origin, best.scenario
    end
  else
    local ip_network_address = key_parts[3]
    local netmasks = iputils.netmasks_by_key_type[key_type]
    local best = nil
    local best_remaining_ttl = nil
    local has_none = false
    for _, netmask in ipairs(netmasks) do
      local item
      if key_type == "ipv4" then
        item = key_type .. "_" .. netmask .. "_" .. iputils.ipv4_band(ip_network_address, netmask)
      end
      if key_type == "ipv6" then
        item = key_type .. "_" .. table.concat(netmask, ":") .. "_" .. iputils.ipv6_band(ip_network_address, netmask)
      end
      local decision_string, flag_id = runtime.cache:get("decision_cache/" .. item)
      ngx.log(ngx.DEBUG, "[CACHE] Looking for '" .. key .. "' in cache")
      if decision_string ~= nil then -- we have it in cache
        if decision_string == "none" or flag_id == 1 then
          ngx.log(ngx.DEBUG, "[CACHE]'" .. key .. "' is in cache with value'" .. decision_string .. "'")
          has_none = true
        else
          ngx.log(ngx.DEBUG, "'" .. key .. "' is in cache with value'" .. decision_string .. "'")
          local candidate = decision_utils.get_best_from_cache_value(decision_string, now)
          if candidate ~= nil then
            if decision_utils.is_higher_precedence(candidate, best) then
              best = candidate
              if candidate.expires_at ~= nil and candidate.expires_at > 0 then
                best_remaining_ttl = math.max(0, candidate.expires_at - now)
              elseif flag_id ~= nil and flag_id > 1 then
                best_remaining_ttl = math.max(0, flag_id - now)
              else
                local rem = runtime.cache:ttl("decision_cache/" .. item)
                if rem ~= nil and rem > 0 then
                  best_remaining_ttl = rem
                else
                  best_remaining_ttl = nil
                end
              end
            end
            if best.type == "ban" then
              break
            end
          end
        end
      end
    end

    if best ~= nil then
      if best.origin ~= nil and best.origin ~= "" then
        ngx.log(ngx.DEBUG, "'" .. "ipversion: " .. ip_version .. " origin: " .. best.origin .. "' is counted")
        metrics:increment("dropped", 1, {ip_type=ip_version, origin=best.origin})
      end
      return false, best.type or "", nil, best.id, best_remaining_ttl, best.origin, best.scenario
    end
    if has_none then
      return true, nil, nil, nil, nil, nil, nil
    end
  end

  -- if live mode, query lapi
  if runtime.conf["MODE"] == "live" then
    ngx.log(ngx.DEBUG, "live mode")
    local ok, remediation, origin, err, decision_id, remaining_ttl, scenario
    if runtime.conf["USE_TLS_AUTH"] then
      ok, remediation, origin, err, decision_id, remaining_ttl, scenario = live:live_query_tls(
        ip,
        runtime.conf["API_URL"],
        runtime.conf["REQUEST_TIMEOUT"],
        runtime.conf["CACHE_EXPIRATION"],
        runtime.userAgent,
        runtime.conf["SSL_VERIFY"],
        runtime.conf["TLS_CLIENT_CERT_PARSED"],
        runtime.conf["TLS_CLIENT_KEY_PARSED"],
        runtime.conf["BOUNCING_ON_TYPE"],
        runtime.conf["SCENARIOS_CONTAINING"],
        runtime.conf["SCENARIOS_NOT_CONTAINING"]
      )
    else
      ok, remediation, origin, err, decision_id, remaining_ttl, scenario = live:live_query_api(
        ip,
        runtime.conf["API_URL"],
        runtime.conf["REQUEST_TIMEOUT"],
        runtime.conf["CACHE_EXPIRATION"],
        REMEDIATION_API_KEY_HEADER,
        runtime.conf['API_KEY'],
        runtime.userAgent,
        runtime.conf["SSL_VERIFY"],
        runtime.conf["BOUNCING_ON_TYPE"],
        runtime.conf["SCENARIOS_CONTAINING"],
        runtime.conf["SCENARIOS_NOT_CONTAINING"]
      )
    end
    -- debug: wip
    ngx.log(ngx.DEBUG, "live_query: " .. ip .. " | " .. (ok and "not banned with" or "banned with") .. " | " .. tostring(remediation) .. " | " .. tostring(origin) .. " | " .. tostring(err))
    local _, is_ipv4 = iputils.parseIPAddress(ip)
    if is_ipv4 then
      ip_version = "ipv4"
    else
      ip_version = "ipv6"
    end

    if remediation ~= nil and remediation == "ban" then
      metrics:increment("dropped", 1, {ip_type=ip_version, origin=origin} )
    end
    return ok, remediation, err, decision_id, remaining_ttl, origin, scenario
  end
  return true, nil, nil, nil, nil, nil, nil
end

--- @return boolean: true if the IP did not trigger any WAF rule, false otherwise
--- @return string: remediation returned by the WAF
--- @return number: HTTP status code to return to the client
--- @return table: if the WAF returned a challenge, this table contains the body, headers and cookies to return to the client
--- @return string|nil: error message if any, nil otherwise
function csmod.AppSecCheck(ip)
  local httpc = http.new()
  httpc:set_timeouts(runtime.conf["APPSEC_CONNECT_TIMEOUT"], runtime.conf["APPSEC_SEND_TIMEOUT"], runtime.conf["APPSEC_PROCESS_TIMEOUT"])

  local uri = ngx.var.request_uri
  local headers = ngx.req.get_headers(0)

  -- overwrite headers with crowdsec appsec require headers
  headers[APPSEC_IP_HEADER] = ip
  headers[APPSEC_HOST_HEADER] = ngx.var.http_host
  headers[APPSEC_VERB_HEADER] = ngx.var.request_method
  headers[APPSEC_URI_HEADER] = uri
  headers[APPSEC_USER_AGENT_HEADER] = ngx.var.http_user_agent
  headers[APPSEC_API_KEY_HEADER] = runtime.conf["API_KEY"]

  -- set CrowdSec APPSEC Host
  headers["host"] = runtime.conf["APPSEC_HOST"]

  local ok, remediation, status_code = true, "allow", 200
  if runtime.conf["APPSEC_FAILURE_ACTION"] == DENY then
    ok = false
    remediation = runtime.conf["FALLBACK_REMEDIATION"]
    -- no status from the appsec: let the remediation use its own (RET_CODE for ban)
    status_code = nil
  end

  local method = "GET"

  local body, body_len, unreadable_body, close_body = get_body()
  if unreadable_body and runtime.conf["APPSEC_DROP_UNREADABLE_BODY"] then
    ngx.log(ngx.WARN, "Dropping request because body is unreadable and APPSEC_DROP_UNREADABLE_BODY is enabled")
    return false, runtime.conf["FALLBACK_REMEDIATION"], ngx.HTTP_FORBIDDEN, {}, nil
  end
  if body_len > 0 then
    method = "POST"
    -- announce what we are really going to send: a chunked body has no content-length at all,
    -- and lua-resty-http requires one anyway when the body is an iterator
    headers["content-length"] = tostring(body_len)
    if headers["transfer-encoding"] ~= nil then
      headers[APPSEC_TRANSFER_ENCODING_HEADER] = headers["transfer-encoding"]
      headers["transfer-encoding"] = nil
    end
  else
    body = nil
    headers["content-length"] = nil
  end

  local res, err = httpc:request_uri(runtime.conf["APPSEC_URL"], {
    method = method,
    headers = headers,
    body = body,
    ssl_verify = runtime.conf["SSL_VERIFY"],
  })
  httpc:close()
  if close_body ~= nil then
    close_body()
  end

  if err ~= nil then
    -- the appsec stops reading at max_body_size (and after body_read_timeout), answers and closes
    -- the connection: on a large body we are still sending at that point and end up here
    ngx.log(ngx.ERR, "Fallback because of err: " .. err .. " (body: " .. body_len .. " bytes)")
    return ok, remediation, status_code, {}, err
  end

  if res.status == 200 then
    ok = true
    remediation = "allow"
  elseif res.status == 403 then
    ok = false
    ngx.log(ngx.DEBUG, "Appsec body response: " .. res.body)
    local response = cjson.decode(res.body)
    remediation = response.action
    if response.http_status ~= nil then
      ngx.log(ngx.DEBUG, "Got status code from APPSEC: " .. response.http_status)
      status_code = response.http_status
    else
      status_code = ngx.HTTP_FORBIDDEN
    end
    if remediation == "challenge" then
      local appsec_response = {
        body = response.user_body_content,
        headers = response.user_headers,
        cookies = response.user_cookies,
      }
      return ok, remediation, status_code, appsec_response, nil
    end
  elseif res.status == 401 then
    ngx.log(ngx.ERR, "Unauthenticated request to APPSEC")
  else
    ngx.log(ngx.ERR, "Bad request to APPSEC (" .. res.status .. "): " .. res.body)
  end

  return ok, remediation, status_code, {}, nil

end

local function captcha_cache_key(ip, source, decision_id)
  if source == flag.BOUNCER_SOURCE and decision_id ~= nil then
    return "captcha_" .. ip .. "_" .. tostring(decision_id)
  end
  return "captcha_" .. ip
end

--- return if the IP is allowed or not
-- return if the IP is allowed, false otherwise
-- the function is called from nginx access_by_lua_block
-- @param ip the IP to check
function csmod.Allow(ip)
  local remediationSource = flag.BOUNCER_SOURCE
  local ret_code = nil
  local remediation = ""
  local decision_id = nil
  local remaining_ttl = nil
  local decision_origin = nil
  local decision_scenario = nil
  local appsec_response = nil
  local ok = true
  local err = ""
  if runtime.conf["ENABLED"] ~= "false" then

    if runtime.conf["ENABLE_INTERNAL"] == "false" and ngx.req.is_internal() then
      ngx.exit(ngx.DECLINED)
    end

    if utils.table_len(runtime.conf["EXCLUDE_LOCATION"]) > 0 then
      for k, v in pairs(runtime.conf["EXCLUDE_LOCATION"]) do
        if ngx.var.uri == v then
          ngx.log(ngx.ERR, "whitelisted location: " .. v)
          ngx.exit(ngx.DECLINED)
        end
        local uri_to_check = v
        if utils.ends_with(uri_to_check, "/") == false then
          uri_to_check = uri_to_check .. "/"
        end
        if utils.starts_with(ngx.var.uri, uri_to_check) then
          ngx.log(ngx.ERR, "whitelisted location: " .. uri_to_check)
          ngx.exit(ngx.DECLINED)
        end
      end
    end

    if not is_bouncer_enabled()  then
      ngx.log(ngx.ERR, "bouncer disabled by user")
      ngx.exit(ngx.DECLINED)
    end

    ok, remediation, err, decision_id, remaining_ttl, decision_origin, decision_scenario = csmod.allowIp(ip)
    if err ~= nil then
      ngx.log(ngx.ERR, "[Crowdsec] bouncer error: " .. err)
    end

    -- if the ip is now allowed, try to delete its legacy/id-less captcha state in cache.
    -- only a state created for a LAPI decision is dropped here: an appsec captcha
    -- does not depend on the IP having a decision, so deleting it would destroy the
    -- pending verification (or the validated grace period) on every single request
    -- and make the captcha impossible to solve.
    if ok == true then
      local _, cached_flags = ngx.shared.crowdsec_cache:get("captcha_" .. ip)
      local cached_source = flag.GetFlags(cached_flags)
      if cached_source ~= flag.APPSEC_SOURCE then
        ngx.shared.crowdsec_cache:delete("captcha_" .. ip)
      end
    end
  end

  local captcha_ok = runtime.cache:get("captcha_ok")

  -- resolve fallback for LAPI remediation so we know whether LAPI is enforcing a ban
  -- before deciding whether to accept a pending captcha submission.
  local effective_lapi_remediation = remediation
  if not ok and runtime.fallback ~= "" then
    if effective_lapi_remediation == "captcha" and captcha_ok == false then
      effective_lapi_remediation = runtime.fallback
    end
    if effective_lapi_remediation ~= "captcha" and effective_lapi_remediation ~= "ban" and effective_lapi_remediation ~= "challenge" then
      effective_lapi_remediation = runtime.fallback
    end
  end

  -- check whether an active LAPI captcha decision has already been solved by this IP.
  -- if so, LAPI is allowing the request through, so AppSec must still inspect it
  -- (even when ALWAYS_SEND_TO_APPSEC is false) and any pending AppSec captcha
  -- submission must be verified.
  local lapi_captcha_validated = false
  if not ok and effective_lapi_remediation == "captcha" and captcha_ok then
    local bouncer_key = captcha_cache_key(ip, flag.BOUNCER_SOURCE, decision_id)
    local b_uri, b_flags = ngx.shared.crowdsec_cache:get(bouncer_key)
    local b_source, b_state = flag.GetFlags(b_flags)
    if b_uri ~= nil and b_state == flag.VALIDATED_STATE and b_source == flag.BOUNCER_SOURCE then
      lapi_captcha_validated = true
    end
  end

  -- if captcha can be used (configuration is valid) and LAPI is not banning the IP,
  -- we check whether this request is the submission of a captcha we are waiting for.
  -- this is done before querying the appsec: the form is posted back to the URI that
  -- triggered the captcha, so letting the appsec judge it again would just return the
  -- same remediation and we would never get a chance to validate the answer.
  if captcha_ok and (ok == true or effective_lapi_remediation == "captcha") then
    local verify_key = nil
    local previous_uri, source, state_id

    if not ok and effective_lapi_remediation == "captcha" then
      local bouncer_key = captcha_cache_key(ip, flag.BOUNCER_SOURCE, decision_id)
      local b_uri, b_flags = ngx.shared.crowdsec_cache:get(bouncer_key)
      local b_source, b_state = flag.GetFlags(b_flags)
      if b_uri ~= nil and b_state == flag.VERIFY_STATE and b_source == flag.BOUNCER_SOURCE then
        verify_key = bouncer_key
        previous_uri = b_uri
        source = b_source
        state_id = b_state
      elseif bouncer_key ~= "captcha_" .. ip and is_appsec_enabled() and (lapi_captcha_validated or is_always_send_to_appsec()) then
        local a_uri, a_flags = ngx.shared.crowdsec_cache:get("captcha_" .. ip)
        local a_source, a_state = flag.GetFlags(a_flags)
        if a_uri ~= nil and a_state == flag.VERIFY_STATE and a_source == flag.APPSEC_SOURCE then
          verify_key = "captcha_" .. ip
          previous_uri = a_uri
          source = a_source
          state_id = a_state
        end
      end
    else
      local a_uri, a_flags = ngx.shared.crowdsec_cache:get("captcha_" .. ip)
      local a_source, a_state = flag.GetFlags(a_flags)
      if a_uri ~= nil and a_state == flag.VERIFY_STATE then
        verify_key = "captcha_" .. ip
        previous_uri = a_uri
        source = a_source
        state_id = a_state
      end
    end

    if verify_key ~= nil and previous_uri ~= nil and state_id == flag.VERIFY_STATE then
      -- when the body can't be read (see can_read_body), fall through to re-serve the captcha.
      -- this is fine for browsers reloading the captcha page (HTTP/2 GET without content-length):
      -- genuine captcha form submissions are POSTs with content-length set.
      local args, err
      if can_read_body() then
        ngx.req.read_body()
        args, err = ngx.req.get_post_args()
      else
        args = {}
      end

      if args and not err then
        local captcha_res = args[csmod.GetCaptchaBackendKey()] or 0

        if captcha_res ~= 0 then
          local valid, err = csmod.validateCaptcha(captcha_res, ip)

          if err ~= nil then
            ngx.log(ngx.ERR, "Error while validating captcha: " .. err)
          end

          if valid == true then
            -- the captcha has been solved: remember it for 'CAPTCHA_EXPIRATION' so we do
            -- not ask for another one right away. this applies to both sources: an appsec
            -- captcha is triggered by the request itself, so without this grace period the
            -- redirect below would hit the very rule that asked for the captcha and we
            -- would serve it again, forever.
            local succ, err, forcible = ngx.shared.crowdsec_cache:set(
              verify_key,
              previous_uri,
              runtime.conf["CAPTCHA_EXPIRATION"],
              bit.bor(flag.VALIDATED_STATE, source)
            )

            if not succ then
              ngx.log(ngx.ERR, "failed to add key about captcha for ip '" .. ip .. "' in cache: " .. err)
            end

            if forcible then
              ngx.log(ngx.ERR, "Lua shared dict (crowdsec cache) is full, please increase dict size in config")
            end

            -- captcha is valid, we redirect the IP to its previous URI using the GET method
            ngx.req.set_method(ngx.HTTP_GET)
            return ngx.redirect(previous_uri)
          else
            ngx.log(ngx.ALERT, "Invalid captcha from " .. ip)
          end
        end
      end
    end
  end

  -- check with appSec if the remediation component is allowing the IP through
  -- (no LAPI decision, or its LAPI captcha has already been solved)
  -- OR
  -- the user configured the remediation component to always check on the appSec
  if is_appsec_enabled() and (ok == true or lapi_captcha_validated or is_always_send_to_appsec())  then
    local appsecOk, appsecRemediation, status_code, appsec_resp, err = csmod.AppSecCheck(ip)
    if err ~= nil then
      ngx.log(ngx.ERR, "AppSec check: " .. err)
    end
    if appsecOk == false then
      -- Do not downgrade a higher-precedence LAPI decision (e.g. ban) with a weaker AppSec remediation
      if ok == true or decision_utils.remediation_priority(appsecRemediation) >= decision_utils.remediation_priority(effective_lapi_remediation) then
        ok = false
        remediationSource = flag.APPSEC_SOURCE
        remediation = appsecRemediation
        ret_code = status_code
        appsec_response = appsec_resp
      end
    end
  end

  if runtime.fallback ~= "" then
    -- if we can't use captcha, fallback
    if remediation == "captcha" and captcha_ok == false then
      remediation = runtime.fallback
    end

    -- if remediation is not supported, fallback
    if remediation ~= "captcha" and remediation ~= "ban" and remediation ~= "challenge" then
      remediation = runtime.fallback
    end
  end

  if not ok then
      local template_ctx = {
        remote_addr = ip,
        remediation_source = flag.Flags[remediationSource] or "",
        decision_id = remediationSource == flag.BOUNCER_SOURCE and decision_id or nil,
        remaining_ttl = remediationSource == flag.BOUNCER_SOURCE and remaining_ttl or nil,
        decision_origin = remediationSource == flag.BOUNCER_SOURCE and decision_origin or nil,
        decision_scenario = remediationSource == flag.BOUNCER_SOURCE and decision_scenario or nil,
      }
      if remediation == "ban" then
        ngx.log(ngx.ALERT, "[Crowdsec] denied '" .. ip .. "' with '"..remediation.."' (by " .. flag.Flags[remediationSource] .. ")")
        ban.apply(ret_code, template_ctx)
        return
      end
      if remediation == "challenge" then
        if appsec_response ~= nil then
          ngx.log(ngx.DEBUG, "[Crowdsec] challenge '" .. ip .. "' (by " .. flag.Flags[remediationSource] .. ")")
          challenge.apply(ret_code, appsec_response.body, appsec_response.headers, appsec_response.cookies)
          return
        else
          ngx.log(ngx.ERR, "[Crowdsec] challenge remediation for '" .. ip .. "' but no response data, falling back to ban")
          ban.apply(ret_code, template_ctx)
          return
        end
      end
      -- if the remediation is a captcha and captcha is well configured
      if remediation == "captcha" and captcha_ok and ngx.var.uri ~= "/favicon.ico" then
          local ckey = captcha_cache_key(ip, remediationSource, decision_id)
          local previous_uri, flags = ngx.shared.crowdsec_cache:get(ckey)
          local source, state_id, err = flag.GetFlags(flags)
          -- we check if the IP is already in cache for captcha and not yet validated.
          -- a captcha solved for a LAPI decision does not grant a free pass on the appsec
          -- (and the other way around), and each LAPI captcha decision is tracked by its
          -- own decision id so a new captcha decision requires a new verification.
          if previous_uri == nil or state_id ~= flag.VALIDATED_STATE or source ~= remediationSource then
              local uri = ngx.var.uri
              -- in case its not a GET request, we prefer to fallback on referer
              if ngx.req.get_method() ~= "GET" then
                local headers, err = ngx.req.get_headers()
                for k, v in pairs(headers) do
                  if k == "referer" then
                    uri = v
                  end
                end
              end
              local succ, err, forcible = ngx.shared.crowdsec_cache:set(ckey, uri, 60, bit.bor(flag.VERIFY_STATE, remediationSource))
              if not succ then
                ngx.log(ngx.ERR, "failed to add key about captcha for ip '" .. ip .. "' in cache: "..err)
              end
              if forcible then
                ngx.log(ngx.ERR, "Lua shared dict (crowdsec cache) is full, please increase dict size in config")
              end
              ngx.log(ngx.ALERT, "[Crowdsec] denied '" .. ip .. "' with '"..remediation.."'")
              captcha.apply(template_ctx)
              return
          end
      end
  end
  ngx.exit(ngx.DECLINED)
end



-- Use it if you are able to close at shuttime
function csmod.close()
end

return csmod
