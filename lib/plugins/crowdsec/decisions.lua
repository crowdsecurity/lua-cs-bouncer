local cjson = require "cjson"

local M = {}

local REMEDIATION_PRIORITY = {
  ban = 3,
  captcha = 2,
  challenge = 2,
}

--- Return a numeric precedence rank for a remediation type.
--- Higher values take precedence (ban > captcha/challenge > unknown > none).
--- @param remediation_type string|nil
--- @return number
function M.remediation_priority(remediation_type)
  if remediation_type == nil or remediation_type == "" or remediation_type == "none" then
    return 0
  end
  return REMEDIATION_PRIORITY[remediation_type] or 1
end

--- Convert an expiration value into a strictly ordered numeric rank.
--- 0 means no expiration (infinite), positive numbers are timestamps/durations, nil is lowest.
local function expiry_rank(exp)
  if exp == 0 then
    return math.huge
  end
  if exp == nil then
    return -1
  end
  return exp
end

--- Strict weak ordering comparator: returns true iff candidate strictly outranks current.
--- Precedence rules:
---   1. Higher remediation priority wins (ban > captcha > other).
---   2. Among captchas, higher decision id wins so a newly issued captcha is enforced
---      even while an older solved captcha decision is still active; tie-break by expiry.
---   3. Among bans (or other equal-priority types), longer expiration wins; tie-break by id.
--- @param candidate table|nil
--- @param current table|nil
--- @return boolean
function M.is_higher_precedence(candidate, current)
  if candidate == nil then
    return false
  end
  if current == nil then
    return true
  end

  local p_cand = M.remediation_priority(candidate.type)
  local p_curr = M.remediation_priority(current.type)
  if p_cand ~= p_curr then
    return p_cand > p_curr
  end

  local cand_id = tonumber(candidate.id) or 0
  local curr_id = tonumber(current.id) or 0
  local cand_exp = expiry_rank(candidate.expires_at)
  local curr_exp = expiry_rank(current.expires_at)

  if candidate.type == "captcha" then
    if cand_id ~= curr_id then
      return cand_id > curr_id
    end
    return cand_exp > curr_exp
  end

  if cand_exp ~= curr_exp then
    return cand_exp > curr_exp
  end
  return cand_id > curr_id
end

--- Parse a Go duration string (e.g. "1h00m00s", "3h59m55.5s", "500ms") into seconds.
--- Negative durations return 0, nil (already expired).
--- @param duration string
--- @return number ttl in seconds
--- @return string|nil error message
function M.parse_duration(duration)
  if type(duration) ~= "string" or duration == "" then
    return 0, "empty duration"
  end
  if duration:sub(1, 1) == "-" then
    return 0, nil
  end
  local ttl = 0
  local pos = 1
  local len = #duration
  while pos <= len do
    local s, e, num, unit = duration:find("^(%d+%.?%d*)([a-z\194\181]+)", pos)
    if not s then
      return 0, "invalid duration: " .. duration
    end
    local n = tonumber(num)
    if not n then
      return 0, "invalid number in duration: " .. duration
    end
    if unit == "h" then
      ttl = ttl + (n * 3600)
    elseif unit == "m" then
      ttl = ttl + (n * 60)
    elseif unit == "s" then
      ttl = ttl + n
    elseif unit == "ms" then
      ttl = ttl + (n / 1000)
    elseif unit == "us" or unit == "\194\181s" or unit == "ns" then
      -- microseconds and nanoseconds are ignored as too small in this context
    else
      return 0, "unknown unit '" .. unit .. "' in duration: " .. duration
    end
    pos = e + 1
  end
  return ttl, nil
end

--- Check whether a decision entry is expired at timestamp `now`.
function M.is_expired(decision, now)
  if decision == nil then
    return true
  end
  if now ~= nil and decision.expires_at ~= nil and decision.expires_at > 0 and decision.expires_at <= now then
    return true
  end
  return false
end

--- Pick the highest-precedence non-expired decision from a list.
function M.pick_best(list, now)
  local best = nil
  if type(list) ~= "table" then
    return nil
  end
  for _, d in ipairs(list) do
    if not M.is_expired(d, now) then
      if M.is_higher_precedence(d, best) then
        best = d
      end
    end
  end
  return best
end

local function normalize_scenario(scenario)
  if type(scenario) == "string" and scenario ~= "" then
    return scenario
  end
  return nil
end

local function derive_scenario(origin, scenario)
  local norm = normalize_scenario(scenario)
  if norm ~= nil then
    return norm
  end
  if type(origin) == "string" and origin:sub(1, 6) == "lists:" and #origin > 6 then
    return origin:sub(7)
  end
  return nil
end

local function needs_stored_scenario(origin, scenario)
  local norm = normalize_scenario(scenario)
  if norm == nil then
    return nil
  end
  if origin == ("lists:" .. norm) then
    return nil
  end
  return norm
end

--- Encode a single decision into a deterministic JSON array:
---   [type, origin, ip_type], [type, origin, ip_type, id], or [type, origin, ip_type, id_or_null, scenario]
function M.encode_single(decision)
  local origin = decision.origin or ""
  local stored_scenario = needs_stored_scenario(origin, decision.scenario)
  if stored_scenario ~= nil then
    local id_val = decision.id
    if id_val == nil then
      id_val = cjson.null
    end
    return cjson.encode({decision.type, origin, decision.ip_type or "", id_val, stored_scenario})
  end
  if decision.id ~= nil then
    return cjson.encode({decision.type, origin, decision.ip_type or "", decision.id})
  end
  return cjson.encode({decision.type, origin, decision.ip_type or ""})
end

--- Encode a list of decisions for shared-dict storage and compute the dict exptime.
--- Single active decision: [type, origin, ip_type, id?, scenario?] (TTL carried by the dict key itself).
--- Multiple active decisions: [[type, origin, ip_type, id_or_null, expires_at, scenario?], ...]
---   sorted by precedence descending, with dict TTL = max remaining expiration.
--- @param list table list of decision tables
--- @param now number current timestamp in seconds
--- @return string|nil encoded JSON value, or nil if no active decisions remain
--- @return number dict_ttl seconds for ngx.shared.DICT:set
function M.encode_cache_value(list, now)
  local active = {}
  local has_infinite = false
  local max_exp = 0

  for _, d in ipairs(list) do
    if not M.is_expired(d, now) then
      table.insert(active, d)
      if d.expires_at == nil or d.expires_at == 0 then
        has_infinite = true
      elseif d.expires_at > max_exp then
        max_exp = d.expires_at
      end
    end
  end

  if #active == 0 then
    return nil, 0
  end

  local dict_ttl = 0
  if not has_infinite then
    dict_ttl = max_exp - now
    if dict_ttl <= 0 then
      return nil, 0
    end
  end

  if #active == 1 then
    return M.encode_single(active[1]), dict_ttl
  end

  table.sort(active, M.is_higher_precedence)

  local arr = {}
  for _, d in ipairs(active) do
    local origin = d.origin or ""
    local id_val = d.id
    if id_val == nil then
      id_val = cjson.null
    end
    local stored_scenario = needs_stored_scenario(origin, d.scenario)
    if stored_scenario ~= nil then
      table.insert(arr, {d.type, origin, d.ip_type or "", id_val, d.expires_at or 0, stored_scenario})
    else
      table.insert(arr, {d.type, origin, d.ip_type or "", id_val, d.expires_at or 0})
    end
  end

  return cjson.encode(arr), dict_ttl
end

--- Decode a cached value from `decision_cache/<key>` into a list of non-expired decision tables.
--- Handles single-decision JSON arrays, multi-decision JSON arrays, and legacy slash-delimited strings.
--- @param raw string|nil
--- @param now number|nil current timestamp for pruning expired entries
--- @param existing_ttl number|nil remaining TTL from shdict:ttl(key), used when upgrading a single decision
--- @return table list of active decision tables
function M.decode_cache_value(raw, now, existing_ttl)
  if raw == nil or raw == "" or raw == "none" then
    return {}
  end

  if raw:sub(1, 1) == "[" then
    local ok, decoded = pcall(cjson.decode, raw)
    if not ok or type(decoded) ~= "table" or #decoded == 0 then
      return {}
    end

    if type(decoded[1]) == "table" then
      local list = {}
      for _, e in ipairs(decoded) do
        local id = e[4]
        if id == cjson.null then
          id = nil
        end
        local origin = e[2] or ""
        local d = {
          type = e[1],
          origin = origin,
          ip_type = e[3],
          id = id,
          expires_at = e[5],
          scenario = derive_scenario(origin, e[6]),
        }
        if d.type ~= nil and not M.is_expired(d, now) then
          table.insert(list, d)
        end
      end
      return list
    end

    local id = decoded[4]
    if id == cjson.null then
      id = nil
    end
    local expires_at = nil
    if existing_ttl ~= nil then
      if existing_ttl > 0 and now ~= nil then
        expires_at = now + existing_ttl
      else
        expires_at = 0
      end
    end
    local origin = decoded[2] or ""
    return {
      {
        type = decoded[1],
        origin = origin,
        ip_type = decoded[3],
        id = id,
        expires_at = expires_at,
        scenario = derive_scenario(origin, decoded[5]),
      }
    }
  end

  -- Legacy slash-delimited format fallback: "type/origin" or "type/origin/ip_type"
  local parts = {}
  for word in string.gmatch(raw, "([^/]+)") do
    table.insert(parts, word)
  end
  if parts[1] == nil then
    return {}
  end
  local expires_at = nil
  if existing_ttl ~= nil then
    if existing_ttl > 0 and now ~= nil then
      expires_at = now + existing_ttl
    else
      expires_at = 0
    end
  end
  local origin = parts[2] or ""
  return {
    {
      type = parts[1],
      origin = origin,
      ip_type = parts[3],
      id = nil,
      expires_at = expires_at,
      scenario = derive_scenario(origin, nil),
    }
  }
end

--- Decode a cached value and return its highest-precedence non-expired decision.
function M.get_best_from_cache_value(raw, now)
  local list = M.decode_cache_value(raw, now, nil)
  return M.pick_best(list, now)
end

--- Add or update a decision in a list, pruning expired entries.
function M.add_decision(list, new_entry, now)
  local result = {}
  local replaced = false

  for _, d in ipairs(list) do
    if not M.is_expired(d, now) then
      if new_entry.id ~= nil and d.id == new_entry.id then
        table.insert(result, new_entry)
        replaced = true
      elseif new_entry.id == nil and d.id == nil and d.type == new_entry.type and d.origin == new_entry.origin then
        if expiry_rank(new_entry.expires_at) >= expiry_rank(d.expires_at) then
          table.insert(result, new_entry)
        else
          table.insert(result, d)
        end
        replaced = true
      else
        table.insert(result, d)
      end
    end
  end

  if not replaced then
    table.insert(result, new_entry)
  end

  return result
end

--- Remove a deleted decision from a list, pruning expired entries.
--- Matches strictly by decision id when present and non-zero; falls back to type/origin otherwise.
function M.remove_decision(list, target, now)
  local remaining = {}
  local has_id = target.id ~= nil and target.id ~= 0

  for _, d in ipairs(list) do
    if not M.is_expired(d, now) then
      local match = false
      if has_id then
        match = (d.id == target.id)
      else
        local type_match = (target.type == nil or d.type == target.type)
        local origin_match = (target.origin == nil or target.origin == "" or d.origin == target.origin)
        match = type_match and origin_match
      end
      if not match then
        table.insert(remaining, d)
      end
    end
  end

  return remaining
end

return M
