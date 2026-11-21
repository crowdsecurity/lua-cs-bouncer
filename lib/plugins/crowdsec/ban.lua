local utils = require "plugins.crowdsec.utils"
local template = require "plugins.crowdsec.template"


local M = {_TYPE='module', _NAME='ban.funcs', _VERSION='1.0-0'}

M.template_str = ""
M.appsec_template_str = ""
M.redirect_location = ""
M.ret_code = ngx.HTTP_FORBIDDEN


function M.new(template_path, redirect_location, ret_code, appsec_template_path)
    M.template_str = ""
    M.appsec_template_str = ""
    M.redirect_location = redirect_location
    M.ret_code = ngx.HTTP_FORBIDDEN

    ret_code_ok = false
    if ret_code ~= nil and ret_code ~= 0 and ret_code ~= "" then
        for k, v in pairs(utils.HTTP_CODE) do
            if k == ret_code then
                M.ret_code = utils.HTTP_CODE[ret_code]
                ret_code_ok = true
                break
            end
        end
        if ret_code_ok == false then
            ngx.log(ngx.ERR, "RET_CODE '" .. ret_code .. "' is not supported, using default HTTP code " .. M.ret_code)
        end
    end

    template_file_ok = false
    if (template_path ~= nil and template_path ~= "" and utils.file_exist(template_path) == true) then
        M.template_str = utils.read_file(template_path)
        if M.template_str ~= nil then
            template_file_ok = true
        end
    end

    if appsec_template_path ~= nil and appsec_template_path ~= "" then
        if utils.file_exist(appsec_template_path) == true then
            local appsec_tpl = utils.read_file(appsec_template_path)
            if appsec_tpl ~= nil then
                M.appsec_template_str = appsec_tpl
            end
        else
            ngx.log(ngx.ERR, "APPSEC_TEMPLATE_PATH '" .. appsec_template_path .. "' doesn't exist, falling back to ban template for AppSec bans")
        end
    end

    if template_file_ok == false and (M.redirect_location == nil or M.redirect_location == "") then
        ngx.log(ngx.ERR, "BAN_TEMPLATE_PATH and REDIRECT_LOCATION variable are empty, will return HTTP " .. M.ret_code  .. " for ban decisions")
    end

    return nil
end



function M.apply(...)
    local args = {...}
    local ret_code = args[1]
    local context = args[2]

    ngx.log(ngx.DEBUG, "args:" .. tostring(args[1]))

    local status = 0
    if ret_code ~= nil then
        status = ret_code
    else
        status = M.ret_code
    end

    ngx.log(ngx.DEBUG, "BAN: status=" .. status .. ", redirect_location=" .. M.redirect_location .. ", template_str=" .. M.template_str)
    if context ~= nil and context.remediation_source == "appsec" and M.appsec_template_str ~= "" then
        ngx.header.content_type = "text/html"
        ngx.header.cache_control = "no-cache"
        ngx.status = status
        local view = template.compile(M.appsec_template_str, template.request_vars(status, context), true)
        ngx.say(view)
        ngx.exit(status)
        return
    end
    if M.redirect_location ~= "" then
        ngx.redirect(M.redirect_location)
        return
    end
    if M.template_str ~= "" then
        ngx.header.content_type = "text/html"
        ngx.header.cache_control = "no-cache"
        ngx.status = status
        local view = template.compile(M.template_str, template.request_vars(status, context), true)
        ngx.say(view)
        ngx.exit(status)
        return
    end
 
    ngx.exit(status)

    return
end

return M
