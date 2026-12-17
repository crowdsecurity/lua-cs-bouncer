use Test::Nginx::Socket 'no_plan';

run_tests();

__DATA__

=== TEST 1: live mode - solved captcha does not bypass an added ban decision (issue #155)

--- main_config
load_module /usr/share/nginx/modules/ndk_http_module.so;
load_module /usr/share/nginx/modules/ngx_http_lua_module.so;

--- http_config

lua_package_path './lib/?.lua;;';
lua_shared_dict crowdsec_cache 50m;
lua_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;

init_by_lua_block
{
        cs = require "crowdsec"
        local ok, err = cs.init("./t/conf_t/28_live_multi_decision_crowdsec_nginx_bouncer.conf", "crowdsec-nginx-bouncer/v1.0.8")
        if ok == nil then
                ngx.log(ngx.ERR, "[Crowdsec] " .. err)
                error()
        end
        local captcha = require "plugins.crowdsec.captcha"
        captcha.Validate = function(captcha_res, remote_ip)
                return captcha_res == "valid-token", nil
        end
}

server {
    listen 8081;

    location = /v1/decisions {
        content_by_lua_block {
            local phase = ngx.shared.crowdsec_cache:get("test_phase") or "captcha"
            if phase == "captcha" then
                ngx.print('[{"duration":"4h00m00s","id":10,"origin":"crowdsec","scenario":"http-probing","scope":"Ip","type":"captcha","value":"1.1.1.30"}]')
            else
                -- captcha comes first in LAPI response, ban comes second
                ngx.print('[{"duration":"4h00m00s","id":10,"origin":"crowdsec","scenario":"http-probing","scope":"Ip","type":"captcha","value":"1.1.1.30"},{"duration":"4h00m00s","id":20,"origin":"crowdsec","scenario":"http-bf","scope":"Ip","type":"ban","value":"1.1.1.30"}]')
            end
        }
    }
}

--- config

location = /t {
    set_real_ip_from 127.0.0.1;
    real_ip_header   X-Forwarded-For;
    real_ip_recursive on;
    access_by_lua_block {
        local cs = require "crowdsec"
        cs.Allow(ngx.var.remote_addr)
    }
    content_by_lua_block {
        ngx.say("Hello, world")
    }
}

location = /set_phase {
    content_by_lua_block {
        local cache = ngx.shared.crowdsec_cache
        cache:set("test_phase", ngx.var.arg_phase)
        -- expire cached decision to trigger a fresh LAPI lookup immediately
        for _, k in ipairs(cache:get_keys(0)) do
            if string.sub(k, 1, 15) == "decision_cache/" then
                cache:delete(k)
            end
        end
        ngx.say("ok")
    }
}

--- more_headers
X-Forwarded-For: 1.1.1.30
Content-Type: application/x-www-form-urlencoded

--- pipelined_requests eval
[
    "GET /t",
    "POST /t\ng-recaptcha-response=valid-token",
    "GET /t",
    "GET /set_phase?phase=escalated",
    "GET /t",
    "GET /t",
]

--- error_code eval
[200, 302, 200, 200, 403, 403]

--- response_body_like eval
[
    "CrowdSec Captcha",
    "302 Found",
    "^Hello, world\$",
    "^ok\$",
    "Nope",
    "Nope",
]


=== TEST 2: live mode - per-decision captcha tracking requires solving a new captcha decision

--- main_config
load_module /usr/share/nginx/modules/ndk_http_module.so;
load_module /usr/share/nginx/modules/ngx_http_lua_module.so;

--- http_config

lua_package_path './lib/?.lua;;';
lua_shared_dict crowdsec_cache 50m;
lua_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;

init_by_lua_block
{
        cs = require "crowdsec"
        local ok, err = cs.init("./t/conf_t/28_live_multi_decision_crowdsec_nginx_bouncer.conf", "crowdsec-nginx-bouncer/v1.0.8")
        if ok == nil then
                ngx.log(ngx.ERR, "[Crowdsec] " .. err)
                error()
        end
        local captcha = require "plugins.crowdsec.captcha"
        captcha.Validate = function(captcha_res, remote_ip)
                return captcha_res == "valid-token", nil
        end
}

server {
    listen 8081;

    location = /v1/decisions {
        content_by_lua_block {
            local phase = ngx.shared.crowdsec_cache:get("test_phase") or "first"
            if phase == "first" then
                ngx.print('[{"duration":"4h00m00s","id":10,"origin":"crowdsec","scenario":"http-probing","scope":"Ip","type":"captcha","value":"1.1.1.31"}]')
            else
                ngx.print('[{"duration":"4h00m00s","id":10,"origin":"crowdsec","scenario":"http-probing","scope":"Ip","type":"captcha","value":"1.1.1.31"},{"duration":"1h00m00s","id":30,"origin":"crowdsec","scenario":"http-probing-2","scope":"Ip","type":"captcha","value":"1.1.1.31"}]')
            end
        }
    }
}

--- config

location = /t {
    set_real_ip_from 127.0.0.1;
    real_ip_header   X-Forwarded-For;
    real_ip_recursive on;
    access_by_lua_block {
        local cs = require "crowdsec"
        cs.Allow(ngx.var.remote_addr)
    }
    content_by_lua_block {
        ngx.say("Hello, world")
    }
}

location = /set_phase {
    content_by_lua_block {
        local cache = ngx.shared.crowdsec_cache
        cache:set("test_phase", ngx.var.arg_phase)
        for _, k in ipairs(cache:get_keys(0)) do
            if string.sub(k, 1, 15) == "decision_cache/" then
                cache:delete(k)
            end
        end
        ngx.say("ok")
    }
}

--- more_headers
X-Forwarded-For: 1.1.1.31
Content-Type: application/x-www-form-urlencoded

--- pipelined_requests eval
[
    "GET /t",
    "POST /t\ng-recaptcha-response=valid-token",
    "GET /t",
    "GET /set_phase?phase=second",
    "GET /t",
    "POST /t\ng-recaptcha-response=valid-token",
    "GET /t",
]

--- error_code eval
[200, 302, 200, 200, 200, 302, 200]

--- response_body_like eval
[
    "CrowdSec Captcha",
    "302 Found",
    "^Hello, world\$",
    "^ok\$",
    "CrowdSec Captcha",
    "302 Found",
    "^Hello, world\$",
]


=== TEST 3: live mode - pending captcha submission is blocked if IP gets banned before POST

--- main_config
load_module /usr/share/nginx/modules/ndk_http_module.so;
load_module /usr/share/nginx/modules/ngx_http_lua_module.so;

--- http_config

lua_package_path './lib/?.lua;;';
lua_shared_dict crowdsec_cache 50m;
lua_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;

init_by_lua_block
{
        cs = require "crowdsec"
        local ok, err = cs.init("./t/conf_t/28_live_multi_decision_crowdsec_nginx_bouncer.conf", "crowdsec-nginx-bouncer/v1.0.8")
        if ok == nil then
                ngx.log(ngx.ERR, "[Crowdsec] " .. err)
                error()
        end
        local captcha = require "plugins.crowdsec.captcha"
        captcha.Validate = function(captcha_res, remote_ip)
                return captcha_res == "valid-token", nil
        end
}

server {
    listen 8081;

    location = /v1/decisions {
        content_by_lua_block {
            local phase = ngx.shared.crowdsec_cache:get("test_phase") or "captcha"
            if phase == "captcha" then
                ngx.print('[{"duration":"4h00m00s","id":10,"origin":"crowdsec","scenario":"http-probing","scope":"Ip","type":"captcha","value":"1.1.1.32"}]')
            else
                ngx.print('[{"duration":"4h00m00s","id":10,"origin":"crowdsec","scenario":"http-probing","scope":"Ip","type":"captcha","value":"1.1.1.32"},{"duration":"4h00m00s","id":20,"origin":"crowdsec","scenario":"http-bf","scope":"Ip","type":"ban","value":"1.1.1.32"}]')
            end
        }
    }
}

--- config

location = /t {
    set_real_ip_from 127.0.0.1;
    real_ip_header   X-Forwarded-For;
    real_ip_recursive on;
    access_by_lua_block {
        local cs = require "crowdsec"
        cs.Allow(ngx.var.remote_addr)
    }
    content_by_lua_block {
        ngx.say("Hello, world")
    }
}

location = /set_phase {
    content_by_lua_block {
        local cache = ngx.shared.crowdsec_cache
        cache:set("test_phase", ngx.var.arg_phase)
        for _, k in ipairs(cache:get_keys(0)) do
            if string.sub(k, 1, 15) == "decision_cache/" then
                cache:delete(k)
            end
        end
        ngx.say("ok")
    }
}

--- more_headers
X-Forwarded-For: 1.1.1.32
Content-Type: application/x-www-form-urlencoded

--- pipelined_requests eval
[
    "GET /t",
    "GET /set_phase?phase=banned",
    "POST /t\ng-recaptcha-response=valid-token",
]

--- error_code eval
[200, 200, 403]

--- response_body_like eval
[
    "CrowdSec Captcha",
    "^ok\$",
    "Nope",
]


=== TEST 4: live mode - BOUNCING_ON_TYPE=ban filters non-matching decisions and still picks ban

--- main_config
load_module /usr/share/nginx/modules/ndk_http_module.so;
load_module /usr/share/nginx/modules/ngx_http_lua_module.so;

--- http_config

lua_package_path './lib/?.lua;;';
lua_shared_dict crowdsec_cache 50m;
lua_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;

init_by_lua_block
{
        cs = require "crowdsec"
        local ok, err = cs.init("./t/conf_t/28_live_ban_only_crowdsec_nginx_bouncer.conf", "crowdsec-nginx-bouncer/v1.0.8")
        if ok == nil then
                ngx.log(ngx.ERR, "[Crowdsec] " .. err)
                error()
        end
}

server {
    listen 8081;

    location = /v1/decisions {
        content_by_lua_block {
            local args = ngx.req.get_uri_args()
            if args.ip == "1.1.1.33" then
                ngx.print('[{"duration":"4h00m00s","id":10,"origin":"crowdsec","scenario":"s1","scope":"Ip","type":"captcha","value":"1.1.1.33"}]')
            else
                ngx.print('[{"duration":"4h00m00s","id":10,"origin":"crowdsec","scenario":"s1","scope":"Ip","type":"captcha","value":"1.1.1.34"},{"duration":"4h00m00s","id":20,"origin":"crowdsec","scenario":"s2","scope":"Ip","type":"ban","value":"1.1.1.34"}]')
            end
        }
    }
}

--- config

location = /t {
    set_real_ip_from 127.0.0.1;
    real_ip_header   X-Forwarded-For;
    real_ip_recursive on;
    access_by_lua_block {
        local cs = require "crowdsec"
        cs.Allow(ngx.var.remote_addr)
    }
    content_by_lua_block {
        ngx.say("Hello, world")
    }
}

--- more_headers eval
[
    "X-Forwarded-For: 1.1.1.33",
    "X-Forwarded-For: 1.1.1.33",
    "X-Forwarded-For: 1.1.1.34",
]

--- pipelined_requests eval
[
    "GET /t",
    "GET /t",
    "GET /t",
]

--- error_code eval
[200, 200, 403]

--- response_body_like eval
[
    "^Hello, world\$",
    "^Hello, world\$",
    "Nope",
]
