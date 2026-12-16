# Regression test for issue #174: IPv6 addresses must be parsed with the AF_INET6 value of
# the running OS (Linux 10, FreeBSD 28, OpenBSD/NetBSD 24, macOS 30), and an address that
# inet_pton rejects must not be returned as a valid (all zero) address.
#
# TEST 28 runs on the real libc. The other tests replace ffi.C.inet_pton with one that only
# knows the AF_INET6 value of another OS (it returns -1 for any other family, like libc does),
# because the CI only runs on Linux. They fail with the hard coded 10.

use Test::Nginx::Socket 'no_plan';

run_tests();

__DATA__

=== TEST 28: IPv6 parsing returns the address, and nil for invalid input

--- main_config
load_module /usr/share/nginx/modules/ndk_http_module.so;
load_module /usr/share/nginx/modules/ngx_http_lua_module.so;

--- http_config

lua_package_path './lib/?.lua;;';

--- config

location /t {
    content_by_lua_block {
        local iputils = require "plugins.crowdsec.iputils"
        for _, ip in ipairs({"::1", "2001:db8::1", "fe80::1:2", "not-an-ip", "2001:db8::g", "1:2:3:4:5:6:7:8:9"}) do
            local addr = iputils.parseIPAddress(ip)
            if addr == nil then
                ngx.say(ip, " invalid")
            else
                ngx.say(ip, " ", string.format("%08x:%08x:%08x:%08x", addr.uint32[3], addr.uint32[2], addr.uint32[1], addr.uint32[0]))
            end
        end
    }
}

--- request
GET /t

--- response_body
::1 00000000:00000000:00000000:00000001
2001:db8::1 20010db8:00000000:00000000:00000001
fe80::1:2 fe800000:00000000:00000000:00010002
not-an-ip invalid
2001:db8::g invalid
1:2:3:4:5:6:7:8:9 invalid

--- error_code: 200

=== TEST 31: IPv6 parsing on macOS (AF_INET6 = 30)

--- main_config
load_module /usr/share/nginx/modules/ndk_http_module.so;
load_module /usr/share/nginx/modules/ngx_http_lua_module.so;

--- http_config

lua_package_path './lib/?.lua;;';

--- config

location /t {
    content_by_lua_block {
        local real = require "ffi"
        local fake_af = 30
        package.loaded["ffi"] = setmetatable({
            C = { inet_pton = function(af, src, dst)
                if af ~= fake_af then return -1 end
                return real.C.inet_pton(10, src, dst)
            end }
        }, { __index = real })
        local iputils = require "plugins.crowdsec.iputils"
        for _, ip in ipairs({"::1", "2001:db8::1", "not-an-ip"}) do
            local addr = iputils.parseIPAddress(ip)
            if addr == nil then
                ngx.say(ip, " invalid")
            else
                ngx.say(ip, " ", string.format("%08x:%08x", addr.uint32[1], addr.uint32[0]))
            end
        end
    }
}

--- request
GET /t

--- response_body
::1 00000000:00000001
2001:db8::1 00000000:00000001
not-an-ip invalid

--- error_code: 200

=== TEST 32: IPv6 parsing on FreeBSD (AF_INET6 = 28)

--- main_config
load_module /usr/share/nginx/modules/ndk_http_module.so;
load_module /usr/share/nginx/modules/ngx_http_lua_module.so;

--- http_config

lua_package_path './lib/?.lua;;';

--- config

location /t {
    content_by_lua_block {
        local real = require "ffi"
        local fake_af = 28
        package.loaded["ffi"] = setmetatable({
            C = { inet_pton = function(af, src, dst)
                if af ~= fake_af then return -1 end
                return real.C.inet_pton(10, src, dst)
            end }
        }, { __index = real })
        local iputils = require "plugins.crowdsec.iputils"
        for _, ip in ipairs({"::1", "2001:db8::1", "not-an-ip"}) do
            local addr = iputils.parseIPAddress(ip)
            if addr == nil then
                ngx.say(ip, " invalid")
            else
                ngx.say(ip, " ", string.format("%08x:%08x", addr.uint32[1], addr.uint32[0]))
            end
        end
    }
}

--- request
GET /t

--- response_body
::1 00000000:00000001
2001:db8::1 00000000:00000001
not-an-ip invalid

--- error_code: 200

=== TEST 33: IPv6 parsing on OpenBSD/NetBSD (AF_INET6 = 24)

--- main_config
load_module /usr/share/nginx/modules/ndk_http_module.so;
load_module /usr/share/nginx/modules/ngx_http_lua_module.so;

--- http_config

lua_package_path './lib/?.lua;;';

--- config

location /t {
    content_by_lua_block {
        local real = require "ffi"
        local fake_af = 24
        package.loaded["ffi"] = setmetatable({
            C = { inet_pton = function(af, src, dst)
                if af ~= fake_af then return -1 end
                return real.C.inet_pton(10, src, dst)
            end }
        }, { __index = real })
        local iputils = require "plugins.crowdsec.iputils"
        for _, ip in ipairs({"::1", "2001:db8::1", "not-an-ip"}) do
            local addr = iputils.parseIPAddress(ip)
            if addr == nil then
                ngx.say(ip, " invalid")
            else
                ngx.say(ip, " ", string.format("%08x:%08x", addr.uint32[1], addr.uint32[0]))
            end
        end
    }
}

--- request
GET /t

--- response_body
::1 00000000:00000001
2001:db8::1 00000000:00000001
not-an-ip invalid

--- error_code: 200

=== TEST 34: no known AF_INET6 value works (every address is invalid)

--- main_config
load_module /usr/share/nginx/modules/ndk_http_module.so;
load_module /usr/share/nginx/modules/ngx_http_lua_module.so;

--- http_config

lua_package_path './lib/?.lua;;';

--- config

location /t {
    content_by_lua_block {
        local real = require "ffi"
        local fake_af = 99
        package.loaded["ffi"] = setmetatable({
            C = { inet_pton = function(af, src, dst)
                if af ~= fake_af then return -1 end
                return real.C.inet_pton(10, src, dst)
            end }
        }, { __index = real })
        local iputils = require "plugins.crowdsec.iputils"
        for _, ip in ipairs({"::1", "2001:db8::1", "not-an-ip"}) do
            local addr = iputils.parseIPAddress(ip)
            if addr == nil then
                ngx.say(ip, " invalid")
            else
                ngx.say(ip, " ", string.format("%08x:%08x", addr.uint32[1], addr.uint32[0]))
            end
        end
    }
}

--- request
GET /t

--- response_body
::1 invalid
2001:db8::1 invalid
not-an-ip invalid

--- error_code: 200
