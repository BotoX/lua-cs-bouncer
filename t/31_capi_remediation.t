use Test::Nginx::Socket 'no_plan';

run_tests();

__DATA__

=== TEST 1: live mode - CAPI_REMEDIATION=captcha turns CAPI bans into captchas while keeping local/list bans as bans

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
        local ok, err = cs.init("./t/conf_t/31_capi_remediation_live.conf", "crowdsec-nginx-bouncer/v1.0.8")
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
            local ip = ngx.var.arg_ip
            if ip == "1.1.1.70" then
                ngx.print('[{"duration":"2h00m00s","id":101,"origin":"CAPI","scenario":"crowdsecurity/ssh-bf","scope":"Ip","type":"ban","value":"1.1.1.70"}]')
            elseif ip == "1.1.1.71" then
                ngx.print('[{"duration":"2h00m00s","id":102,"origin":"crowdsec","scenario":"crowdsecurity/http-probing","scope":"Ip","type":"ban","value":"1.1.1.71"}]')
            elseif ip == "1.1.1.72" then
                -- CAPI ban has longer TTL than local ban; after CAPI_REMEDIATION=captcha, local ban must still win
                ngx.print('[{"duration":"24h00m00s","id":103,"origin":"CAPI","scenario":"crowdsecurity/ssh-bf","scope":"Ip","type":"ban","value":"1.1.1.72"},{"duration":"1h00m00s","id":104,"origin":"crowdsec","scenario":"crowdsecurity/http-bf","scope":"Ip","type":"ban","value":"1.1.1.72"}]')
            else
                ngx.print("null")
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

--- request eval
[
    "GET /t",
    "POST /t\ng-recaptcha-response=valid-token",
    "GET /t",
    "GET /t",
    "GET /t",
]

--- more_headers eval
[
    "X-Forwarded-For: 1.1.1.70",
    "X-Forwarded-For: 1.1.1.70\nContent-Type: application/x-www-form-urlencoded",
    "X-Forwarded-For: 1.1.1.70",
    "X-Forwarded-For: 1.1.1.71",
    "X-Forwarded-For: 1.1.1.72",
]

--- error_code eval
[200, 302, 200, 403, 403]

--- response_body_like eval
[
    '^captcha\|key=[^|]+\|ip=1\.1\.1\.70\|.*\|src=bouncer\|id=101\|.*\|origin=CAPI\|scenario=crowdsecurity/ssh-bf$',
    "302 Found",
    '^Hello, world$',
    '^ban\|ip=1\.1\.1\.71\|.*\|src=bouncer\|id=102\|.*\|origin=crowdsec\|scenario=crowdsecurity/http-probing$',
    '^ban\|ip=1\.1\.1\.72\|.*\|src=bouncer\|id=104\|.*\|origin=crowdsec\|scenario=crowdsecurity/http-bf$',
]


=== TEST 2: stream mode - CAPI_REMEDIATION=captcha rewrites CAPI decisions on stream sync, preserves local ban precedence, and cleans up captcha state on deletion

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
        local ok, err = cs.init("./t/conf_t/31_capi_remediation_stream.conf", "crowdsec-nginx-bouncer/v1.0.8")
        if ok == nil then
                ngx.log(ngx.ERR, "[Crowdsec] " .. err)
                error()
        end
        local captcha = require "plugins.crowdsec.captcha"
        captcha.Validate = function(captcha_res, remote_ip)
                return captcha_res == "valid-token", nil
        end
}

init_worker_by_lua_block
{
        cs = require "crowdsec"
        cs.SetupStream()
}

server {
    listen 8081;

    location = /v1/decisions/stream {
        content_by_lua_block {
            local cache = ngx.shared.crowdsec_cache
            local phase = cache:get("stream_phase") or 1
            if phase == 1 then
                cache:set("stream_phase", 2)
                ngx.print('{"deleted":[],"new":[{"duration":"24h00m00s","id":201,"origin":"CAPI","scenario":"crowdsecurity/ssh-bf","scope":"Ip","type":"ban","value":"1.1.1.80"},{"duration":"24h00m00s","id":202,"origin":"CAPI","scenario":"crowdsecurity/ssh-bf","scope":"Ip","type":"ban","value":"1.1.1.81"},{"duration":"1h00m00s","id":203,"origin":"crowdsec","scenario":"crowdsecurity/http-bf","scope":"Ip","type":"ban","value":"1.1.1.81"}]}')
            elseif phase == 3 then
                cache:set("stream_phase", 4)
                ngx.print('{"deleted":[{"duration":"24h00m00s","id":201,"origin":"CAPI","scenario":"crowdsecurity/ssh-bf","scope":"Ip","type":"ban","value":"1.1.1.80"}],"new":[]}')
            else
                ngx.print('{"deleted":[],"new":[]}')
            end
        }
    }
}

--- config

location = /wait_phase {
    content_by_lua_block {
        local cache = ngx.shared.crowdsec_cache
        local target = tonumber(ngx.var.arg_target)
        if ngx.var.arg_set ~= nil then
            cache:set("stream_phase", tonumber(ngx.var.arg_set))
        end
        for _ = 1, 60 do
            local p = cache:get("stream_phase") or 1
            if p >= target and not cache:get("refreshing") then
                ngx.say("ready:" .. tostring(p))
                return
            end
            ngx.sleep(0.1)
        end
        ngx.status = 504
        ngx.say("timeout:" .. tostring(cache:get("stream_phase")))
    }
}

location = /check_captcha_key {
    content_by_lua_block {
        local v = ngx.shared.crowdsec_cache:get("captcha_1.1.1.80_201")
        ngx.say(v == nil and "nil" or "present")
    }
}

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

--- request eval
[
    "GET /wait_phase?target=2",
    "GET /t",
    "POST /t\ng-recaptcha-response=valid-token",
    "GET /t",
    "GET /check_captcha_key",
    "GET /t",
    "GET /wait_phase?set=3&target=4",
    "GET /check_captcha_key",
    "GET /t",
]

--- more_headers eval
[
    "",
    "X-Forwarded-For: 1.1.1.80",
    "X-Forwarded-For: 1.1.1.80\nContent-Type: application/x-www-form-urlencoded",
    "X-Forwarded-For: 1.1.1.80",
    "",
    "X-Forwarded-For: 1.1.1.81",
    "",
    "",
    "X-Forwarded-For: 1.1.1.80",
]

--- error_code eval
[200, 200, 302, 200, 200, 403, 200, 200, 200]

--- response_body_like eval
[
    '^ready:2$',
    '^captcha\|key=[^|]+\|ip=1\.1\.1\.80\|.*\|src=bouncer\|id=201\|.*\|origin=CAPI\|scenario=crowdsecurity/ssh-bf$',
    "302 Found",
    '^Hello, world$',
    '^present$',
    '^ban\|ip=1\.1\.1\.81\|.*\|src=bouncer\|id=203\|.*\|origin=crowdsec\|scenario=crowdsecurity/http-bf$',
    '^ready:4$',
    '^nil$',
    '^Hello, world$',
]
