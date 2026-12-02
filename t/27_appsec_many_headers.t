use Test::Nginx::Socket 'no_plan';

run_tests();

__DATA__

=== TEST 1: all request headers are forwarded to the appsec, even beyond 100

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
        local ok, err = cs.init("./t/conf_t/27_appsec_many_headers_crowdsec_nginx_bouncer.conf", "crowdsec-nginx-bouncer/v1.0.8")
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
                -- block unless the last header made it through
                if ngx.var.http_x_test_149 == "v149" then
                    ngx.status = 200
                    ngx.print('{"action":"allow"}')
                else
                    ngx.status = 403
                    ngx.print('{"action":"ban","http_status":403}')
                end
            }
       }
}


--- config


location = /t {
    set_real_ip_from 127.0.0.1;
    real_ip_header   X-Forwarded-For;
    real_ip_recursive on;
    # scoped to this location (not http-wide) so the mock appsec server
    # does not itself go through the bouncer and recurse
    access_by_lua_block {
        local cs = require "crowdsec"
        cs.Allow(ngx.var.remote_addr)
    }
    content_by_lua_block {
        ngx.say("Hello, world")
    }
}

--- more_headers
X-Forwarded-For: 1.1.1.2
X-Test-1: v1
X-Test-2: v2
X-Test-3: v3
X-Test-4: v4
X-Test-5: v5
X-Test-6: v6
X-Test-7: v7
X-Test-8: v8
X-Test-9: v9
X-Test-10: v10
X-Test-11: v11
X-Test-12: v12
X-Test-13: v13
X-Test-14: v14
X-Test-15: v15
X-Test-16: v16
X-Test-17: v17
X-Test-18: v18
X-Test-19: v19
X-Test-20: v20
X-Test-21: v21
X-Test-22: v22
X-Test-23: v23
X-Test-24: v24
X-Test-25: v25
X-Test-26: v26
X-Test-27: v27
X-Test-28: v28
X-Test-29: v29
X-Test-30: v30
X-Test-31: v31
X-Test-32: v32
X-Test-33: v33
X-Test-34: v34
X-Test-35: v35
X-Test-36: v36
X-Test-37: v37
X-Test-38: v38
X-Test-39: v39
X-Test-40: v40
X-Test-41: v41
X-Test-42: v42
X-Test-43: v43
X-Test-44: v44
X-Test-45: v45
X-Test-46: v46
X-Test-47: v47
X-Test-48: v48
X-Test-49: v49
X-Test-50: v50
X-Test-51: v51
X-Test-52: v52
X-Test-53: v53
X-Test-54: v54
X-Test-55: v55
X-Test-56: v56
X-Test-57: v57
X-Test-58: v58
X-Test-59: v59
X-Test-60: v60
X-Test-61: v61
X-Test-62: v62
X-Test-63: v63
X-Test-64: v64
X-Test-65: v65
X-Test-66: v66
X-Test-67: v67
X-Test-68: v68
X-Test-69: v69
X-Test-70: v70
X-Test-71: v71
X-Test-72: v72
X-Test-73: v73
X-Test-74: v74
X-Test-75: v75
X-Test-76: v76
X-Test-77: v77
X-Test-78: v78
X-Test-79: v79
X-Test-80: v80
X-Test-81: v81
X-Test-82: v82
X-Test-83: v83
X-Test-84: v84
X-Test-85: v85
X-Test-86: v86
X-Test-87: v87
X-Test-88: v88
X-Test-89: v89
X-Test-90: v90
X-Test-91: v91
X-Test-92: v92
X-Test-93: v93
X-Test-94: v94
X-Test-95: v95
X-Test-96: v96
X-Test-97: v97
X-Test-98: v98
X-Test-99: v99
X-Test-100: v100
X-Test-101: v101
X-Test-102: v102
X-Test-103: v103
X-Test-104: v104
X-Test-105: v105
X-Test-106: v106
X-Test-107: v107
X-Test-108: v108
X-Test-109: v109
X-Test-110: v110
X-Test-111: v111
X-Test-112: v112
X-Test-113: v113
X-Test-114: v114
X-Test-115: v115
X-Test-116: v116
X-Test-117: v117
X-Test-118: v118
X-Test-119: v119
X-Test-120: v120
X-Test-121: v121
X-Test-122: v122
X-Test-123: v123
X-Test-124: v124
X-Test-125: v125
X-Test-126: v126
X-Test-127: v127
X-Test-128: v128
X-Test-129: v129
X-Test-130: v130
X-Test-131: v131
X-Test-132: v132
X-Test-133: v133
X-Test-134: v134
X-Test-135: v135
X-Test-136: v136
X-Test-137: v137
X-Test-138: v138
X-Test-139: v139
X-Test-140: v140
X-Test-141: v141
X-Test-142: v142
X-Test-143: v143
X-Test-144: v144
X-Test-145: v145
X-Test-146: v146
X-Test-147: v147
X-Test-148: v148
X-Test-149: v149

--- request
GET /t

--- response_body
Hello, world

--- error_code: 200
