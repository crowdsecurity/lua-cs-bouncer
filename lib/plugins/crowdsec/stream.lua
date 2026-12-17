local utils = require "plugins.crowdsec.utils"
local cjson = require "cjson"
local metrics = require "plugins.crowdsec.metrics"
local flag = require "plugins.crowdsec.flag"
local decision_utils = require "plugins.crowdsec.decisions"
local stream = {}

stream.__index = stream
stream.cache = ngx.shared.crowdsec_cache

--- Get the number of decisions in the cache for each origin
--- return a table:
  -- table_count[ip_type][origin]
  -- first dimension is the ip type
  -- second dimension is the origin
local function get_decisions_count()
  local table_count = {}
  local now = ngx.now()
  local keys = stream.cache:get_keys(0)
  for _, key in ipairs(keys) do
    if utils.starts_with(key, "decision_cache/") then
      local decision_string = stream.cache:get(key)
      local best = decision_utils.get_best_from_cache_value(decision_string, now)
      if best == nil then
        goto continue
      end
      if best.origin == nil or best.origin == "" then
        ngx.log(ngx.ERR, "decision string without origin: " .. tostring(decision_string))
        goto continue
      end
      if best.ip_type == nil or best.ip_type == "" then
        ngx.log(ngx.ERR, "decision string without ip type: " .. tostring(decision_string))
        goto continue
      end
      if table_count[best.ip_type] == nil then
        table_count[best.ip_type] = {}
      end
      if table_count[best.ip_type][best.origin] == nil then
        ngx.log(ngx.DEBUG, "Adding '" .. best.ip_type .. "/" .. best.origin .. "' in table_count") --debug
        table_count[best.ip_type][best.origin] = 1
      else
        table_count[best.ip_type][best.origin] = table_count[best.ip_type][best.origin] + 1
      end
      ::continue::
    end
  end
  return table_count
end

local function set_refreshing(value)
  local succ, err, forcible = stream.cache:set("refreshing", value)
  if not succ then
    error("Failed to set refreshing key in cache: "..err)
  end
  if forcible then
    ngx.log(ngx.ERR, "Lua shared dict (crowdsec cache) is full, please increase dict size in config")
  end
end

--- Set a value in the stream cache
--- wrapper around ngx.shared.DICT:set using only a prefix to the key
function stream:set(key, value, exptime, flags)
  ngx.log(ngx.DEBUG, "Setting key 'decision_cache/" .. key .. "' in cache with value '" .. value .. "'") -- debug
  local succ, err, forcible = stream.cache:set("decision_cache/" .. key, value, exptime, flags)
  if not succ then
    ngx.log(ngx.ERR, "Failed to set key '" .. key .. "' in cache: " .. err)
  end
  if forcible then
    ngx.log(ngx.ERR, "Lua shared dict (crowdsec cache) is full, please increase dict size in config")
  end
  return succ, err, forcible
end

--- Delete a value from the stream cache
--- wrapper around ngx.shared.DICT:delete using only a prefix to the key
function stream:delete(key)
  return stream.cache:delete("decision_cache/" .. key)
end

--- Get a value from the stream cache
---
function stream:get(key)
  return stream.cache:get("decision_cache/" .. key)
end

--- Get the remaining TTL of a key in the stream cache
---
function stream:ttl(key)
  return stream.cache:ttl("decision_cache/" .. key)
end

function stream:new()
  return self
end

--- Query the local API to get the decisions using API key authentication
-- @param api_url string: the URL of the local API
-- @param timeout number: the timeout for the request
-- @param api_key_header string: the header to use for the API key
-- @param api_key string: the API key to use for the request
-- @param user_agent string: the user agent to use for the request
-- @param ssl_verify boolean: whether to verify the SSL certificate or not
-- @param bouncing_on_type string: the type of decision to bounce on
-- @param scenarios_containing string: comma-separated substrings; only pull decisions whose scenario contains one of them
-- @param scenarios_not_containing string: comma-separated substrings; skip decisions whose scenario contains one of them
function stream:stream_query_api(api_url, timeout, api_key_header, api_key, user_agent, ssl_verify, bouncing_on_type, scenarios_containing, scenarios_not_containing)
  -- As this function is running inside coroutine (with ngx.timer.at),
  -- we need to raise error instead of returning them

  if api_url == "" then
    return "No API URL defined"
  end

  set_refreshing(true)

  local is_startup = stream.cache:get("startup")
  ngx.log(ngx.DEBUG, "startup: " .. tostring(is_startup))
  ngx.log(ngx.DEBUG, "Stream Query API from worker : " .. tostring(ngx.worker.id()) .. " with startup "..tostring(is_startup))
  local link = api_url .. "/v1/decisions/stream?startup=" .. tostring(is_startup) .. utils.scenario_filters(scenarios_containing, scenarios_not_containing)

  local res, err = utils.get_remediation_http_request(link,
                                                      timeout,
                                                      api_key_header,
                                                      api_key,
                                                      user_agent,
                                                      ssl_verify)

  if not res then
    set_refreshing(false)
    ngx.log(ngx.ERR, "request to crowdsec lapi " .. link .. " failed: " .. err)
    return "request to crowdsec lapi " .. link .. " failed: " .. err
  end

  return self:stream_query_process(res, bouncing_on_type)
end

--- Query the local API to get the decisions using mTLS authentication
-- @param api_url string: the URL of the local API
-- @param timeout number: the timeout for the request
-- @param user_agent string: the user agent to use for the request
-- @param ssl_verify boolean: whether to verify the SSL certificate or not
-- @param ssl_client_cert string: path to the client certificate file
-- @param ssl_client_priv_key string: path to the client private key file
-- @param bouncing_on_type string: the type of decision to bounce on
-- @param scenarios_containing string: comma-separated substrings; only pull decisions whose scenario contains one of them
-- @param scenarios_not_containing string: comma-separated substrings; skip decisions whose scenario contains one of them
function stream:stream_query_tls(api_url, timeout, user_agent, ssl_verify, ssl_client_cert, ssl_client_priv_key, bouncing_on_type, scenarios_containing, scenarios_not_containing)
  -- As this function is running inside coroutine (with ngx.timer.at),
  -- we need to raise error instead of returning them

  if api_url == "" then
    return "No API URL defined"
  end

  set_refreshing(true)

  local is_startup = stream.cache:get("startup")
  ngx.log(ngx.DEBUG, "startup: " .. tostring(is_startup))
  ngx.log(ngx.DEBUG, "Stream Query TLS from worker : " .. tostring(ngx.worker.id()) .. " with startup "..tostring(is_startup))
  local link = api_url .. "/v1/decisions/stream?startup=" .. tostring(is_startup) .. utils.scenario_filters(scenarios_containing, scenarios_not_containing)

  local res, err = utils.get_remediation_http_request_tls(link,
                                                          timeout,
                                                          user_agent,
                                                          ssl_verify,
                                                          ssl_client_cert,
                                                          ssl_client_priv_key)

  if not res then
    set_refreshing(false)
    ngx.log(ngx.ERR, "request to crowdsec lapi " .. link .. " failed: " .. err)
    return "request to crowdsec lapi " .. link .. " failed: " .. err
  end

  return self:stream_query_process(res, bouncing_on_type)
end

--- Process the HTTP response from the CrowdSec API
-- @param res table: the HTTP response object
-- @param bouncing_on_type string: the type of decision to bounce on
function stream:stream_query_process(res, bouncing_on_type)
  local succ, err, forcible = stream.cache:set("last_refresh", ngx.time())
  if not succ then
    ngx.log(ngx.ERR, "Failed to set last_refresh key in cache: " .. err)
  end
  if forcible then
    ngx.log(ngx.ERR, "Lua shared dict (crowdsec cache) is full, please increase dict size in config")
  end

  local status = res.status
  local body = res.body

  ngx.log(ngx.DEBUG, "Response:" .. tostring(status) .. " | " .. tostring(body))

  if status~=200 then
    set_refreshing(false)
    ngx.log(ngx.ERR, "HTTP error while request to Local API '" .. status .. "' with message (" .. tostring(body) .. ")")
    return "HTTP error while request to Local API '" .. status .. "' with message (" .. tostring(body) .. ")"
  end

  local decisions = cjson.decode(body)
  local now = ngx.now()

  -- process deleted decisions
  if type(decisions.deleted) == "table" then
    for _, decision in pairs(decisions.deleted) do
      if decision.origin == "lists" and type(decision.scenario) == "string" and decision.scenario ~= "" then
        decision.origin = "lists:" .. decision.scenario
      end

      local key, _ = utils.item_to_string(decision.value, decision.scope)
      if key ~= nil then
        local existing_val = self:get(key)
        if existing_val ~= nil then
          local existing_ttl = self:ttl(key)
          if existing_ttl ~= nil then
            local list = decision_utils.decode_cache_value(existing_val, now, existing_ttl)
            local remaining = decision_utils.remove_decision(list, decision, now)
            if #remaining == 0 then
              self:delete(key)
              ngx.log(ngx.DEBUG, "Deleting '" .. key .. "'")
            else
              local encoded, rem_ttl = decision_utils.encode_cache_value(remaining, now)
              if encoded ~= nil then
                self:set(key, encoded, rem_ttl, 0)
              else
                self:delete(key)
              end
            end
          else
            self:delete(key)
          end
        end
      else
        ngx.log(ngx.WARN, "[Crowdsec] Failed to parse decision value for deletion: " .. tostring(decision.value) .. " with scope: " .. tostring(decision.scope))
      end

      -- cache space for captcha is different; it's used to cache if the captcha has been solved
      if decision.type == "captcha" then
        if decision.id ~= nil then
          stream.cache:delete("captcha_" .. decision.value .. "_" .. tostring(decision.id))
        else
          local _, cached_flags = stream.cache:get("captcha_" .. decision.value)
          local cached_source = flag.GetFlags(cached_flags)
          if cached_source ~= flag.APPSEC_SOURCE then
            stream.cache:delete("captcha_" .. decision.value)
          end
        end
      end
    end
  end

  -- process new decisions
  if type(decisions.new) == "table" then
    for _, decision in pairs(decisions.new) do
      local scenario = type(decision.scenario) == "string" and decision.scenario ~= "" and decision.scenario or nil
      if decision.origin == "lists" and scenario ~= nil then
        decision.origin = "lists:" .. scenario
      end
      if bouncing_on_type == decision.type or bouncing_on_type == "all" then
        local ttl
        ttl, err = decision_utils.parse_duration(decision.duration)
        if err ~= nil then
          ngx.log(ngx.ERR, "[Crowdsec] failed to parse ban duration '" .. tostring(decision.duration) .. "' : " .. err)
        end
        if ttl > 0 then
          local key, ip_type = utils.item_to_string(decision.value, decision.scope)
          if key ~= nil and ip_type ~= nil then
            local list = {}
            local existing_val = self:get(key)
            if existing_val ~= nil then
              local existing_ttl = self:ttl(key)
              if existing_ttl ~= nil then
                list = decision_utils.decode_cache_value(existing_val, now, existing_ttl)
              end
            end
            local new_entry = {
              type = decision.type,
              origin = decision.origin or "",
              ip_type = ip_type,
              id = decision.id,
              expires_at = now + ttl,
              scenario = scenario,
            }
            local updated = decision_utils.add_decision(list, new_entry, now)
            local encoded, new_ttl = decision_utils.encode_cache_value(updated, now)
            if encoded ~= nil then
              local succ, err, forcible = self:set(key, encoded, new_ttl, 0) -- 0 means it's a true remediation decision
              ngx.log(ngx.DEBUG, "Adding '" .. key .. "' in cache for '" .. tostring(new_ttl) .. "' seconds " .. encoded) -- debug
              if not succ then
                ngx.log(ngx.ERR, "failed to add " .. decision.value .. " : " .. err)
              end
              if forcible then
                ngx.log(ngx.ERR, "Lua shared dict (crowdsec cache) is full, please increase dict size in config")
              end
            end
          else
            ngx.log(ngx.WARN, "[Crowdsec] Failed to parse decision value: " .. tostring(decision.value) .. " with scope: " .. tostring(decision.scope) .. " - skipping decision")
          end
        end
      end
    end
  end

  -- not startup anymore after first callback
  local succ, err, forcible = stream.cache:set("startup", false)
  if not succ then
    ngx.log(ngx.ERR, "failed to set startup key in cache: "..err)
  end
  if forcible then
    ngx.log(ngx.ERR, "Lua shared dict (crowdsec cache) is full, please increase dict size in config")
  end

  set_refreshing(false)
  ngx.log(ngx.DEBUG, "end of stream_query_process")
  return nil
end

function stream:refresh_metrics()
  local table_count = get_decisions_count()
    for ip_type, table_origin in pairs(table_count) do
      for origin, count in pairs(table_origin) do
        local labels = {origin = origin, ip_type = ip_type}
        metrics:add_to_metrics("active_decisions/" .. utils.table_to_string(labels))
        local succ, err, forcible = stream.cache:set("metrics_active_decisions/" .. utils.table_to_string(labels), count)
        if not succ then
          ngx.log(ngx.ERR, "failed to add "..  "metrics_active_decisions_" .. origin .. "/" .. ip_type .. ": ".. err)
        end
        if forcible then
          ngx.log(ngx.ERR, "Lua shared dict (crowdsec cache) is full, please increase dict size in config")
        end
      end
    end
end

return stream
