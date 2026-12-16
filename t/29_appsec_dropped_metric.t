# Regression test for issue #166: a request blocked by the appsec is counted in the dropped metric.

use Test::Nginx::Socket 'no_plan';

run_tests();

__DATA__

=== TEST 29: a request blocked by the appsec increments the dropped metric with the appsec origin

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
        local ok, err = cs.init("./t/conf_t/29_appsec_dropped_metric_crowdsec_nginx_bouncer.conf", "crowdsec-nginx-bouncer/v1.0.8")
        if ok == nil then
                ngx.log(ngx.ERR, "[Crowdsec] " .. err)
                error()
        end
        ngx.log(ngx.ALERT, "[Crowdsec] Initialisation done")
}

server {
    listen 8081;

       location = /v1/decisions {
            content_by_lua_block {
                ngx.print('null')
            }
       }
}

server {
    listen 7422;

       location / {
            content_by_lua_block {
                ngx.status = 403
                ngx.print('{"action":"ban","http_status":403}')
            }
       }
}


--- config


location = /t {
    set_real_ip_from 127.0.0.1;
    real_ip_header   X-Forwarded-For;
    real_ip_recursive on;
    
    # scoped to the location so the mock LAPI/appsec servers do not go
    # through the bouncer themselves (the appsec would call itself in a loop)
    access_by_lua_block {
        local cs = require "crowdsec"
        cs.Allow(ngx.var.remote_addr)
    }
    content_by_lua_block {
        ngx.say("Hello, world")
    }
    log_by_lua_block {
        local cache = ngx.shared.crowdsec_cache
        for _, key in ipairs(cache:get_keys(0)) do
            if key:find("^metrics_dropped") then
                print("DEBUG METRIC:" .. key .. ":" .. tostring(cache:get(key)))
            end
        end
    }
}

--- more_headers
X-Forwarded-For: 1.1.1.2
--- request
GET /t

--- error_code: 403
--- grep_error_log eval
qr/DEBUG METRIC:[^ ]*/
--- grep_error_log_out
DEBUG METRIC:metrics_dropped/ip_type=ipv4&origin=appsec&:1



=== TEST 30: a request blocked by a decision and by the appsec is counted once, with the decision origin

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
        local ok, err = cs.init("./t/conf_t/29_appsec_dropped_metric_crowdsec_nginx_bouncer.conf", "crowdsec-nginx-bouncer/v1.0.8")
        if ok == nil then
                ngx.log(ngx.ERR, "[Crowdsec] " .. err)
                error()
        end
        ngx.log(ngx.ALERT, "[Crowdsec] Initialisation done")
}

server {
    listen 8081;

       location = /v1/decisions {
            content_by_lua_block {
                ngx.print('[{"duration":"1h00m00s","id":1,"origin":"cscli","scenario":"manual","scope":"Ip","type":"ban","value":"1.1.1.3"}]')
            }
       }
}

server {
    listen 7422;

       location / {
            content_by_lua_block {
                ngx.status = 403
                ngx.print('{"action":"ban","http_status":403}')
            }
       }
}


--- config


location = /t {
    set_real_ip_from 127.0.0.1;
    real_ip_header   X-Forwarded-For;
    real_ip_recursive on;
    set $crowdsec_always_send_to_appsec 1;
    # scoped to the location so the mock LAPI/appsec servers do not go
    # through the bouncer themselves (the appsec would call itself in a loop)
    access_by_lua_block {
        local cs = require "crowdsec"
        cs.Allow(ngx.var.remote_addr)
    }
    content_by_lua_block {
        ngx.say("Hello, world")
    }
    log_by_lua_block {
        local cache = ngx.shared.crowdsec_cache
        for _, key in ipairs(cache:get_keys(0)) do
            if key:find("^metrics_dropped") then
                print("DEBUG METRIC:" .. key .. ":" .. tostring(cache:get(key)))
            end
        end
    }
}

--- more_headers
X-Forwarded-For: 1.1.1.3
--- request
GET /t

--- error_code: 403
--- grep_error_log eval
qr/DEBUG METRIC:[^ ]*/
--- grep_error_log_out
DEBUG METRIC:metrics_dropped/ip_type=ipv4&origin=cscli&:1
