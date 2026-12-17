local cjson = require "cjson"
local utils = require "plugins.crowdsec.utils"
local decision_utils = require "plugins.crowdsec.decisions"

local live = {}
live.__index = live

live.cache = ngx.shared.crowdsec_cache

--- Create a new live object
-- Create a new live object to query the live API
-- @return live: the live object

function live:new()
  return self
end

--- Live query the API to get the decision for the IP using API key authentication
-- Query the live API to get the decision for the IP in real time
-- @param ip string: the IP to query
-- @param api_url string: the URL of the LAPI
-- @param timeout number: the timeout of the request to lapi
-- @param cache_expiration number: the expiration time of the cache
-- @param api_key_header string: the authorization header to use for the lapi request
-- @param api_key string: the API key to use for the lapi request
-- @param user_agent string: the user agent to use for the lapi request
-- @param ssl_verify boolean: whether to verify the SSL certificate or not
-- @param bouncing_on_type string: the type of decision to bounce on
-- @param scenarios_containing string: comma-separated substrings; only consider decisions whose scenario contains one of them
-- @param scenarios_not_containing string: comma-separated substrings; ignore decisions whose scenario contains one of them
-- @return boolean: true if the IP is allowed, false if the IP is blocked
-- @return string: the type of the decision
-- @return string: the origin of the decision
-- @return string: the error message if any
function live:live_query_api(ip, api_url, timeout, cache_expiration, api_key_header, api_key, user_agent, ssl_verify, bouncing_on_type, scenarios_containing, scenarios_not_containing)
  local link = api_url .. "/v1/decisions?ip=" .. ip .. utils.scenario_filters(scenarios_containing, scenarios_not_containing)
  local res, err = utils.get_remediation_http_request(link, timeout, api_key_header, api_key, user_agent, ssl_verify)

  if not res then
    ngx.log(ngx.ERR, "failed to query LAPI " .. link .. ": ".. err)
    return true, nil, nil, "request failed: ".. err, nil
  end

  return self:live_query_process(res, ip, cache_expiration, bouncing_on_type, link)
end

--- Live query the API to get the decision for the IP using mTLS authentication
-- Query the live API to get the decision for the IP in real time
-- @param ip string: the IP to query
-- @param api_url string: the URL of the LAPI
-- @param timeout number: the timeout of the request to lapi
-- @param cache_expiration number: the expiration time of the cache
-- @param user_agent string: the user agent to use for the lapi request
-- @param ssl_verify boolean: whether to verify the SSL certificate or not
-- @param ssl_client_cert string: path to the client certificate file
-- @param ssl_client_priv_key string: path to the client private key file
-- @param bouncing_on_type string: the type of decision to bounce on
-- @param scenarios_containing string: comma-separated substrings; only consider decisions whose scenario contains one of them
-- @param scenarios_not_containing string: comma-separated substrings; ignore decisions whose scenario contains one of them
-- @return boolean: true if the IP is allowed, false if the IP is blocked
-- @return string: the type of the decision
-- @return string: the origin of the decision
-- @return string: the error message if any
-- @return number|nil: the id of the winning decision
function live:live_query_tls(ip, api_url, timeout, cache_expiration, user_agent, ssl_verify, ssl_client_cert, ssl_client_priv_key, bouncing_on_type, scenarios_containing, scenarios_not_containing)
  local link = api_url .. "/v1/decisions?ip=" .. ip .. utils.scenario_filters(scenarios_containing, scenarios_not_containing)
  local res, err = utils.get_remediation_http_request_tls(link, timeout, user_agent, ssl_verify, ssl_client_cert, ssl_client_priv_key)

  if not res then
    ngx.log(ngx.ERR, "failed to query LAPI " .. link .. ": ".. err)
    return true, nil, nil, "request failed: ".. err, nil
  end

  return self:live_query_process(res, ip, cache_expiration, bouncing_on_type, link)
end

local function cache_none(ip, cache_expiration)
  local key, _ = utils.item_to_string(ip, "ip")
  if key == nil then
    ngx.log(ngx.WARN, "[Crowdsec] Failed to parse IP address for caching: " .. tostring(ip) .. " - skipping cache")
    return
  end
  local succ, err, forcible = live.cache:set("decision_cache/" .. key, "none", cache_expiration, 1)
  ngx.log(ngx.DEBUG, "[CACHE] Adding '" .. key .. "' in cache for '" .. cache_expiration .. "' seconds") --debug
  if not succ then
    ngx.log(ngx.ERR, "failed to add ip '" .. ip .. "' in cache: " .. err)
  end
  if forcible then
    ngx.log(ngx.ERR, "Lua shared dict (crowdsec cache) is full, please increase dict size in config")
  end
end

--- Process the HTTP response from the CrowdSec API for live queries
-- @param res table: the HTTP response object
-- @param ip string: the IP being queried
-- @param cache_expiration number: the expiration time of the cache
-- @param bouncing_on_type string: the type of decision to bounce on
-- @param link string: the API link for error reporting
-- @return boolean: true if the IP is allowed, false if the IP is blocked
-- @return string: the type of the decision
-- @return string: the origin of the decision
-- @return string: the error message if any
-- @return number|nil: the id of the winning decision
-- @return number|nil: remaining TTL in seconds
-- @return string|nil: the scenario of the winning decision
function live:live_query_process(res, ip, cache_expiration, bouncing_on_type, link)
  local status = res.status
  local body = res.body
  if status ~= 200 then
    return true, nil, nil, "Http error " .. status .. " while talking to LAPI (" .. link .. ")", nil
  end

  if body == nil or body == "" or body == "null" then
    cache_none(ip, cache_expiration)
    return true, nil, nil, nil, nil
  end

  local ok_decode, decoded = pcall(cjson.decode, body)
  if not ok_decode or decoded == nil or decoded == cjson.null or type(decoded) ~= "table" or #decoded == 0 then
    cache_none(ip, cache_expiration)
    return true, nil, nil, nil, nil
  end

  local best = nil
  for _, decision in ipairs(decoded) do
    if type(decision) == "table" and (bouncing_on_type == decision.type or bouncing_on_type == "all") then
      local origin = decision.origin or ""
      local scenario = type(decision.scenario) == "string" and decision.scenario ~= "" and decision.scenario or nil
      if origin == "lists" and scenario ~= nil then
        origin = "lists:" .. scenario
      end
      local key, ip_type = utils.item_to_string(decision.value, decision.scope)
      if key == nil then
        ngx.log(ngx.WARN, "[Crowdsec] Failed to parse decision value for caching: " .. tostring(decision.value) .. " with scope: " .. tostring(decision.scope) .. " - skipping decision")
      else
        local duration_ttl = nil
        if type(decision.duration) == "string" and decision.duration ~= "" then
          local parsed_ttl, parse_err = decision_utils.parse_duration(decision.duration)
          if parse_err == nil and parsed_ttl > 0 then
            duration_ttl = parsed_ttl
          end
        end
        local candidate = {
          type = decision.type,
          origin = origin,
          ip_type = ip_type,
          id = decision.id,
          expires_at = duration_ttl,
          scenario = scenario,
          key = key,
          value = decision.value,
        }
        if decision_utils.is_higher_precedence(candidate, best) then
          best = candidate
        end
      end
    end
  end

  if best == nil then
    cache_none(ip, cache_expiration)
    return true, nil, nil, nil, nil
  end

  local cache_value = decision_utils.encode_single(best)
  local cache_flags = 0
  if best.expires_at ~= nil and best.expires_at > 0 then
    local exp_ts = math.floor(ngx.time() + best.expires_at)
    if exp_ts > 1 and exp_ts <= 4294967295 then
      cache_flags = exp_ts
    end
  end
  local succ, err, forcible = live.cache:set("decision_cache/" .. best.key, cache_value, cache_expiration, cache_flags)
  ngx.log(ngx.DEBUG, "[CACHE] Adding '" .. best.key .. "' in cache for '" .. cache_expiration .. "' seconds with decision type'" .. best.type .. "'with origin'" .. best.origin) --debug
  if not succ then
    ngx.log(ngx.ERR, "failed to add " .. tostring(best.value) .. " : " .. err)
  end
  if forcible then
    ngx.log(ngx.ERR, "Lua shared dict (crowdsec cache) is full, please increase dict size in config")
  end

  return false, best.type, best.origin, nil, best.id, best.expires_at, best.scenario
end

return live
