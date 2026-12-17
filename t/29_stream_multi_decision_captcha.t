use Test::Nginx::Socket 'no_plan';

run_tests();

__DATA__

=== TEST 1: stream mode - solved captcha is blocked by added ban and stays blocked when captcha is deleted (issue #155)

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
        local ok, err = cs.init("./t/conf_t/29_stream_multi_decision_crowdsec_nginx_bouncer.conf", "crowdsec-nginx-bouncer/v1.0.8")
        if ok == nil then
                ngx.log(ngx.ERR, "[Crowdsec] " .. err)
                error()
        end
        local captcha = require "plugins.crowdsec.captcha"
        captcha.Validate = function(captcha_res, remote_ip)
                return captcha_res == "valid-token", nil
        end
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

location = /stream_push {
    content_by_lua_block {
        local stream = require "plugins.crowdsec.stream"
        ngx.req.read_body()
        local body = ngx.req.get_body_data()
        local err = stream:stream_query_process({ status = 200, body = body }, "all")
        if err ~= nil then
            ngx.status = 500
            ngx.say(err)
            return
        end
        ngx.say("pushed")
    }
}

--- more_headers
X-Forwarded-For: 1.1.1.40
Content-Type: application/x-www-form-urlencoded

--- pipelined_requests eval
[
    'POST /stream_push' . "\n" . '{"deleted":[],"new":[{"duration":"4h00m00s","id":10,"origin":"crowdsec","scenario":"http-probing","scope":"Ip","type":"captcha","value":"1.1.1.40"}]}',
    "GET /t",
    "POST /t\ng-recaptcha-response=valid-token",
    "GET /t",
    'POST /stream_push' . "\n" . '{"deleted":[],"new":[{"duration":"4h00m00s","id":20,"origin":"crowdsec","scenario":"http-bf","scope":"Ip","type":"ban","value":"1.1.1.40"}]}',
    "GET /t",
    'POST /stream_push' . "\n" . '{"deleted":[{"duration":"4h00m00s","id":10,"origin":"crowdsec","scenario":"http-probing","scope":"Ip","type":"captcha","value":"1.1.1.40"}],"new":[]}',
    "GET /t",
    'POST /stream_push' . "\n" . '{"deleted":[{"duration":"4h00m00s","id":20,"origin":"crowdsec","scenario":"http-bf","scope":"Ip","type":"ban","value":"1.1.1.40"}],"new":[]}',
    "GET /t",
]

--- error_code eval
[200, 200, 302, 200, 200, 403, 200, 403, 200, 200]

--- response_body_like eval
[
    "^pushed\$",
    "CrowdSec Captcha",
    "302 Found",
    "^Hello, world\$",
    "^pushed\$",
    "Nope",
    "^pushed\$",
    "Nope",
    "^pushed\$",
    "^Hello, world\$",
]


=== TEST 2: stream mode - captcha after ban in new[] does not overwrite ban, and deleting ban falls back to captcha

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
        local ok, err = cs.init("./t/conf_t/29_stream_multi_decision_crowdsec_nginx_bouncer.conf", "crowdsec-nginx-bouncer/v1.0.8")
        if ok == nil then
                ngx.log(ngx.ERR, "[Crowdsec] " .. err)
                error()
        end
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

location = /stream_push {
    content_by_lua_block {
        local stream = require "plugins.crowdsec.stream"
        ngx.req.read_body()
        local body = ngx.req.get_body_data()
        local err = stream:stream_query_process({ status = 200, body = body }, "all")
        if err ~= nil then
            ngx.status = 500
            ngx.say(err)
            return
        end
        ngx.say("pushed")
    }
}

--- more_headers
X-Forwarded-For: 1.1.1.41

--- pipelined_requests eval
[
    'POST /stream_push' . "\n" . '{"deleted":[],"new":[{"duration":"1h00m00s","id":20,"origin":"crowdsec","scenario":"http-bf","scope":"Ip","type":"ban","value":"1.1.1.41"},{"duration":"4h00m00s","id":10,"origin":"crowdsec","scenario":"http-probing","scope":"Ip","type":"captcha","value":"1.1.1.41"}]}',
    "GET /t",
    'POST /stream_push' . "\n" . '{"deleted":[{"duration":"1h00m00s","id":20,"origin":"crowdsec","scenario":"http-bf","scope":"Ip","type":"ban","value":"1.1.1.41"}],"new":[]}',
    "GET /t",
]

--- error_code eval
[200, 403, 200, 200]

--- response_body_like eval
[
    "^pushed\$",
    "Nope",
    "^pushed\$",
    "CrowdSec Captcha",
]


=== TEST 3: stream mode - per-decision captcha tracking challenges on new captcha decision and retains prior solved decision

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
        local ok, err = cs.init("./t/conf_t/29_stream_multi_decision_crowdsec_nginx_bouncer.conf", "crowdsec-nginx-bouncer/v1.0.8")
        if ok == nil then
                ngx.log(ngx.ERR, "[Crowdsec] " .. err)
                error()
        end
        local captcha = require "plugins.crowdsec.captcha"
        captcha.Validate = function(captcha_res, remote_ip)
                return captcha_res == "valid-token", nil
        end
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

location = /stream_push {
    content_by_lua_block {
        local stream = require "plugins.crowdsec.stream"
        ngx.req.read_body()
        local body = ngx.req.get_body_data()
        local err = stream:stream_query_process({ status = 200, body = body }, "all")
        if err ~= nil then
            ngx.status = 500
            ngx.say(err)
            return
        end
        ngx.say("pushed")
    }
}

--- more_headers
X-Forwarded-For: 1.1.1.42
Content-Type: application/x-www-form-urlencoded

--- pipelined_requests eval
[
    'POST /stream_push' . "\n" . '{"deleted":[],"new":[{"duration":"4h00m00s","id":10,"origin":"crowdsec","scenario":"s1","scope":"Ip","type":"captcha","value":"1.1.1.42"}]}',
    "GET /t",
    "POST /t\ng-recaptcha-response=valid-token",
    "GET /t",
    'POST /stream_push' . "\n" . '{"deleted":[],"new":[{"duration":"1h00m00s","id":20,"origin":"crowdsec","scenario":"s2","scope":"Ip","type":"captcha","value":"1.1.1.42"}]}',
    "GET /t",
    "POST /t\ng-recaptcha-response=valid-token",
    "GET /t",
    'POST /stream_push' . "\n" . '{"deleted":[{"duration":"1h00m00s","id":20,"origin":"crowdsec","scenario":"s2","scope":"Ip","type":"captcha","value":"1.1.1.42"}],"new":[]}',
    "GET /t",
]

--- error_code eval
[200, 200, 302, 200, 200, 200, 302, 200, 200, 200]

--- response_body_like eval
[
    "^pushed\$",
    "CrowdSec Captcha",
    "302 Found",
    "^Hello, world\$",
    "^pushed\$",
    "CrowdSec Captcha",
    "302 Found",
    "^Hello, world\$",
    "^pushed\$",
    "^Hello, world\$",
]


=== TEST 4: stream mode - cross-scope Range ban beats solved IP captcha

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
        local ok, err = cs.init("./t/conf_t/29_stream_multi_decision_crowdsec_nginx_bouncer.conf", "crowdsec-nginx-bouncer/v1.0.8")
        if ok == nil then
                ngx.log(ngx.ERR, "[Crowdsec] " .. err)
                error()
        end
        local captcha = require "plugins.crowdsec.captcha"
        captcha.Validate = function(captcha_res, remote_ip)
                return captcha_res == "valid-token", nil
        end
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

location = /stream_push {
    content_by_lua_block {
        local stream = require "plugins.crowdsec.stream"
        ngx.req.read_body()
        local body = ngx.req.get_body_data()
        local err = stream:stream_query_process({ status = 200, body = body }, "all")
        if err ~= nil then
            ngx.status = 500
            ngx.say(err)
            return
        end
        ngx.say("pushed")
    }
}

--- more_headers
X-Forwarded-For: 1.1.1.43
Content-Type: application/x-www-form-urlencoded

--- pipelined_requests eval
[
    'POST /stream_push' . "\n" . '{"deleted":[],"new":[{"duration":"4h00m00s","id":10,"origin":"crowdsec","scenario":"s1","scope":"Ip","type":"captcha","value":"1.1.1.43"}]}',
    "GET /t",
    "POST /t\ng-recaptcha-response=valid-token",
    "GET /t",
    'POST /stream_push' . "\n" . '{"deleted":[],"new":[{"duration":"4h00m00s","id":30,"origin":"CAPI","scenario":"s2","scope":"Range","type":"ban","value":"1.1.1.0/24"}]}',
    "GET /t",
]

--- error_code eval
[200, 200, 302, 200, 200, 403]

--- response_body_like eval
[
    "^pushed\$",
    "CrowdSec Captcha",
    "302 Found",
    "^Hello, world\$",
    "^pushed\$",
    "Nope",
]
