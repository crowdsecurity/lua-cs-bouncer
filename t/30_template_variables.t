use Test::Nginx::Socket 'no_plan';

run_tests();

__DATA__

=== TEST 1: ban template interpolates per-request variables using cs.Allow(ip)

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
        local ok, err = cs.init("./t/conf_t/30_template_variables_crowdsec_nginx_bouncer.conf", "crowdsec-nginx-bouncer/v1.0.8")
        if ok == nil then
                ngx.log(ngx.ERR, "[Crowdsec] " .. err)
                error()
        end
}

server {
    listen 8081;

    location = /v1/decisions {
        content_by_lua_block {
            ngx.print('[{"duration":"1h00m00s","id":42,"origin":"crowdsec","scenario":"http-bf","scope":"Ip","type":"ban","value":"203.0.113.7"}]')
        }
    }
}

--- config

location = /t {
    access_by_lua_block {
        local cs = require "crowdsec"
        -- intentionally pass an IP different from ngx.var.remote_addr (127.0.0.1)
        cs.Allow("203.0.113.7")
    }
    content_by_lua_block {
        ngx.say("ok")
    }
}

--- more_headers
Host: login.example.com

--- request
GET /t

--- error_code: 403
--- response_body_like
^ban\|ip=203\.0\.113\.7\|ts=\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} [+-]\d{4}\|utc=\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\|req=[0-9a-f]{32}\|host=login\.example\.com\|status=403\|src=bouncer\|id=42\|rem=1h$


=== TEST 2: AppSec ban template sets remediation_source=appsec, AppSec status_code, and empty decision_id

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
        local ok, err = cs.init("./t/conf_t/30_template_variables_crowdsec_nginx_bouncer.conf", "crowdsec-nginx-bouncer/v1.0.8")
        if ok == nil then
                ngx.log(ngx.ERR, "[Crowdsec] " .. err)
                error()
        end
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
            ngx.print('{"action":"ban","http_status":429}')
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
        ngx.say("ok")
    }
}

--- more_headers
Host: api.example.com
X-Forwarded-For: 198.51.100.9

--- request
GET /t

--- error_code: 429
--- response_body_like
^ban\|ip=198\.51\.100\.9\|ts=\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} [+-]\d{4}\|utc=\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\|req=[0-9a-f]{32}\|host=api\.example\.com\|status=429\|src=appsec\|id=\|rem=$


=== TEST 3: captcha template interpolates both static config vars and per-request variables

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
        local ok, err = cs.init("./t/conf_t/30_template_variables_crowdsec_nginx_bouncer.conf", "crowdsec-nginx-bouncer/v1.0.8")
        if ok == nil then
                ngx.log(ngx.ERR, "[Crowdsec] " .. err)
                error()
        end
}

server {
    listen 8081;

    location = /v1/decisions {
        content_by_lua_block {
            ngx.print('[{"duration":"1h00m00s","id":99,"origin":"crowdsec","scenario":"http-probing","scope":"Ip","type":"captcha","value":"198.51.100.12"}]')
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
        ngx.say("ok")
    }
}

--- more_headers
Host: portal.example.com
X-Forwarded-For: 198.51.100.12

--- request
GET /t

--- error_code: 200
--- response_body_like
^captcha\|key=test-site-key\|ip=198\.51\.100\.12\|ts=\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} [+-]\d{4}\|utc=\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\|req=[0-9a-f]{32}\|host=portal\.example\.com\|status=200\|src=bouncer\|id=99\|rem=1h$


=== TEST 4: template.compile escapes HTML, preserves literal percent signs, and prevents second-order interpolation

--- main_config
load_module /usr/share/nginx/modules/ndk_http_module.so;
load_module /usr/share/nginx/modules/ngx_http_lua_module.so;

--- http_config

lua_package_path './lib/?.lua;;';
lua_shared_dict crowdsec_cache 50m;

--- config

location = /t {
    content_by_lua_block {
        local template = require "plugins.crowdsec.template"
        local out = template.compile(
            "a={{host}}|b={{req}}|c={{missing}}",
            {
                host = '<script>"x"&\'%1%0{{req}}</script>',
                req = "SECRET_REQ_ID",
            },
            true
        )
        ngx.say(out)
    }
}

--- request
GET /t

--- error_code: 200
--- response_body
a=&lt;script&gt;&quot;x&quot;&amp;&#39;%1%0{{req}}&lt;/script&gt;|b=SECRET_REQ_ID|c={{missing}}


=== TEST 5: APPSEC_TEMPLATE_PATH is used for AppSec blocks while BAN_TEMPLATE_PATH stays for LAPI bans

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
        local ok, err = cs.init("./t/conf_t/30_template_variables_appsec_crowdsec_nginx_bouncer.conf", "crowdsec-nginx-bouncer/v1.0.8")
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
            if args.ip == "198.51.100.50" then
                ngx.print('[{"duration":"1h00m00s","id":77,"origin":"crowdsec","scenario":"http-bf","scope":"Ip","type":"ban","value":"198.51.100.50"}]')
            else
                ngx.print('null')
            end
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
    access_by_lua_block {
        local cs = require "crowdsec"
        cs.Allow(ngx.var.remote_addr)
    }
    content_by_lua_block {
        ngx.say("ok")
    }
}

--- more_headers eval
[
    "Host: app.example.com\r\nX-Forwarded-For: 198.51.100.51",
    "Host: app.example.com\r\nX-Forwarded-For: 198.51.100.50",
]

--- pipelined_requests eval
[
    "GET /t",
    "GET /t",
]

--- error_code eval
[403, 403]

--- response_body_like eval
[
    '^appsec_blocked\|ip=198\.51\.100\.51\|ts=\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} [+-]\d{4}\|utc=\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\|req=[0-9a-f]{32}\|host=app\.example\.com\|status=403\|src=appsec\|id=\|rem=$',
    '^ban\|ip=198\.51\.100\.50\|ts=\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} [+-]\d{4}\|utc=\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\|req=[0-9a-f]{32}\|host=app\.example\.com\|status=403\|src=bouncer\|id=77\|rem=1h$',
]
