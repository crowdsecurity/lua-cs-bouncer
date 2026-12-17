local template = {}

local HTML_ESCAPE_MAP = {
  ["&"] = "&amp;",
  ["<"] = "&lt;",
  [">"] = "&gt;",
  ['"'] = "&quot;",
  ["'"] = "&#39;",
}

--- Escape HTML special characters to prevent XSS when interpolating request data.
--- @param str any
--- @return string
function template.escape_html(str)
  if str == nil then
    return ""
  end
  return (tostring(str):gsub('[&<>"\']', HTML_ESCAPE_MAP))
end

--- Substitute `{{key}}` placeholders in `template_str` in a single pass.
--- Unknown keys (not present in `args`) are left untouched so static init-time
--- compilation and per-request rendering can compose cleanly.
--- @param template_str string
--- @param args table
--- @param escape_html boolean|nil when true, HTML-escape substituted values
--- @return string
function template.compile(template_str, args, escape_html)
  if template_str == nil or template_str == "" then
    return ""
  end
  if type(args) ~= "table" or not template_str:find("{{", 1, true) then
    return template_str
  end

  return (template_str:gsub("{{([%w_]+)}}", function(key)
    local v = args[key]
    if v == nil then
      return nil
    end
    local val = tostring(v)
    if escape_html then
      val = template.escape_html(val)
    end
    return val
  end))
end

--- Format a duration in seconds into a concise human-readable string (e.g. "45s", "12m 30s", "1h 15m", "2d 3h").
--- Returns "" when seconds is nil or <= 0.
--- @param seconds number|nil
--- @return string
function template.format_duration(seconds)
  if type(seconds) ~= "number" or seconds <= 0 then
    return ""
  end
  local total = math.ceil(seconds)
  if total < 60 then
    return tostring(total) .. "s"
  end
  if total < 3600 then
    local m = math.floor(total / 60)
    local s = total % 60
    if s == 0 then
      return tostring(m) .. "m"
    end
    return tostring(m) .. "m " .. tostring(s) .. "s"
  end
  if total < 86400 then
    local h = math.floor(total / 3600)
    local m = math.floor((total % 3600) / 60)
    if m == 0 then
      return tostring(h) .. "h"
    end
    return tostring(h) .. "h " .. tostring(m) .. "m"
  end
  local d = math.floor(total / 86400)
  local h = math.floor((total % 86400) / 3600)
  if h == 0 then
    return tostring(d) .. "d"
  end
  return tostring(d) .. "d " .. tostring(h) .. "h"
end

--- Build per-request template variables for ban and captcha HTML templates.
--- @param status number|string HTTP status code being returned
--- @param context table|nil optional { remote_addr, remediation_source, decision_id, remaining_ttl, decision_origin, decision_scenario }
--- @return table
function template.request_vars(status, context)
  local ctx = context or {}
  local now = ngx.time()
  local remote_addr = ctx.remote_addr
  if remote_addr == nil or remote_addr == "" then
    remote_addr = ngx.var.remote_addr or ""
  end

  return {
    remote_addr = remote_addr,
    timestamp = os.date("%Y-%m-%d %H:%M:%S %z", now),
    timestamp_utc = os.date("!%Y-%m-%dT%H:%M:%SZ", now),
    request_id = ngx.var.request_id or "",
    host = ngx.var.host or "",
    status_code = status ~= nil and tostring(status) or "",
    remediation_source = ctx.remediation_source or "",
    decision_id = ctx.decision_id ~= nil and tostring(ctx.decision_id) or "",
    remaining_time = template.format_duration(ctx.remaining_ttl),
    decision_origin = ctx.decision_origin or "",
    decision_scenario = ctx.decision_scenario or "",
  }
end

return template
