-- All keys share a slot. Redis TIME keeps multiple gateway instances on the same clock.
local block = redis.call('PTTL', KEYS[1])
if block > 0 then return {3, block, 0, 0, 0} end
local failures = tonumber(redis.call('GET', KEYS[8]) or '0')
if ARGV[7] == '1' and failures >= tonumber(ARGV[8]) then
    return {1, math.max(1000, redis.call('PTTL', KEYS[8])), 0, 0, failures}
end
local now = redis.call('TIME')
local millis = tonumber(now[1]) * 1000 + math.floor(tonumber(now[2]) / 1000)
local function observe(key)
    local count = redis.call('INCR', key)
    if count == 1 then redis.call('PEXPIRE', key, 10000) end
    return count
end
local frequency = observe(KEYS[5])
local repeats = observe(KEYS[6])
local function bucket(key, rate, capacity)
    local state = redis.call('HMGET', key, 'tokens', 'time')
    local previous = tonumber(state[2]) or millis
    local tokens = math.min(capacity, (tonumber(state[1]) or capacity) + math.max(0, millis - previous) * rate / 1000)
    return tokens, math.max(0, math.ceil((1 - tokens) * 1000 / rate)), math.max(millis, previous)
end
local rate, capacity = tonumber(ARGV[1]), tonumber(ARGV[2])
local endpointRate, endpointCapacity = tonumber(ARGV[3]), tonumber(ARGV[4])
local globalRate = tonumber(ARGV[9])
local ip, waitIp, timeIp = bucket(KEYS[2], rate, capacity)
local endpoint, waitEndpoint, timeEndpoint = bucket(KEYS[3], endpointRate, endpointCapacity)
local global, waitGlobal, timeGlobal = bucket(KEYS[4], globalRate, globalRate)
local wait = math.max(waitIp, waitEndpoint, waitGlobal)
if wait > 0 then
    if math.max(waitIp, waitEndpoint) > 0 then
        local violations = observe(KEYS[7])
        if violations >= tonumber(ARGV[5]) then
            local ttl = tonumber(ARGV[6]) * 1000
            redis.call('SET', KEYS[1], 'AUTO', 'PX', ttl)
            redis.call('DEL', KEYS[7])
            return {2, ttl, frequency, repeats, failures}
        end
    end
    return {1, wait, frequency, repeats, failures}
end
local function save(key, tokens, time, bucketRate, bucketCapacity)
    redis.call('HSET', key, 'tokens', tokens - 1, 'time', time)
    redis.call('PEXPIRE', key, math.ceil(bucketCapacity * 1000 / bucketRate) + 1000)
end
save(KEYS[2], ip, timeIp, rate, capacity)
save(KEYS[3], endpoint, timeEndpoint, endpointRate, endpointCapacity)
save(KEYS[4], global, timeGlobal, globalRate, globalRate)
return {0, 0, frequency, repeats, failures}
