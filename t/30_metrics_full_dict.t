# The metrics are still sent, with the component data, after other entries
# have evicted everything older from a full shared dict (cs-nginx-bouncer#105).

use Test::Nginx::Socket 'no_plan';

run_tests();

__DATA__

=== TEST 30: metrics are sent after a full dict evicted its older entries

--- main_config
load_module /usr/share/nginx/modules/ndk_http_module.so;
load_module /usr/share/nginx/modules/ngx_http_lua_module.so;

--- http_config

lua_package_path './lib/?.lua;;';
lua_shared_dict crowdsec_cache 1m;
lua_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;


init_by_lua_block
{
        cs = require "crowdsec"
        local ok, err = cs.init("./t/conf_t/11_live_crowdsec_nginx_bouncer.conf", "crowdsec-nginx-bouncer/v1.0.8")
        if ok == nil then
                ngx.log(ngx.ERR, "[Crowdsec] " .. err)
                error()
        end
        ngx.log(ngx.ALERT, "[Crowdsec] Initialisation done")
        -- shortening the metrics timer
        cs.debug_metrics()
}

access_by_lua_block {
        local cs = require "crowdsec"
        cs.Allow(ngx.var.remote_addr)
}

init_worker_by_lua_block {
        cs = require "crowdsec"
        local mode = cs.get_mode()
        if string.lower(mode) == "stream" then
           ngx.log(ngx.INFO, "Initilizing stream mode for worker " .. tostring(ngx.worker.id()))
           cs.SetupStream()
        end

        if ngx.worker.id() == 0 then
           ngx.log(ngx.INFO, "Initilizing metrics for worker " .. tostring(ngx.worker.id()))
           cs.SetupMetrics()
        end
}

server {
    listen 8081;

    location = /v1/decisions {
        content_by_lua_block {
          ngx.print("null")
        }
      }
      location = /v1/usage-metrics {
        content_by_lua_block {
          ngx.req.read_body()
          local component = require("cjson").decode(ngx.req.get_body_data())["remediation_components"][1]
          print("EXTRACT METRICS JSON:" .. component["type"] .. "/" .. component["version"] .. "/" .. type(component["utc_startup_timestamp"]) .. " ")
          ngx.status = 201
          ngx.say("Created")
        }
      }
}


--- config

location = /t {
    content_by_lua_block {
        local cache = ngx.shared.crowdsec_cache
        for i = 1, 3000 do
            cache:set("filler_" .. i, string.rep("x", 1000))
        end
        ngx.say(cache:get("metrics_startup_time"))
    }
}

--- request
GET /t

--- error_code: 200
--- response_body
nil
--- grep_error_log eval
qr/EXTRACT METRICS JSON:[^ ]*/
--- grep_error_log_out
EXTRACT METRICS JSON:lua-bouncer/crowdsec-nginx-bouncer/v1.0.8/number
--- wait: 18
