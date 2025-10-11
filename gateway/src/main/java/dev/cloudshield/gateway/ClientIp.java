package dev.cloudshield.gateway;

import io.netty.util.NetUtil;
import java.net.InetAddress;
import java.util.Arrays;
import java.util.Set;
import java.util.stream.Collectors;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.stereotype.Component;

@Component
class ClientIp {
    private final Set<String> trusted;

    ClientIp(@Value("${shield.trusted-proxies}") String proxies) {
        trusted = Arrays.stream(proxies.split(",")).map(String::trim).filter(s -> !s.isEmpty())
            .map(ClientIp::normalize).collect(Collectors.toUnmodifiableSet());
    }

    static String normalize(String ip) {
        if (ip == null || ip.length() > 45 || ip.contains("%")
            || (!NetUtil.isValidIpV4Address(ip) && !NetUtil.isValidIpV6Address(ip))) {
            throw new IllegalArgumentException("Enter a valid IPv4 or IPv6 address");
        }
        try {
            return InetAddress.getByAddress(NetUtil.createByteArrayFromIpAddressString(ip)).getHostAddress();
        } catch (java.net.UnknownHostException invalid) {
            throw new IllegalArgumentException("Invalid IP address", invalid);
        }
    }

    String resolve(ServerHttpRequest request) {
        var address = request.getRemoteAddress();
        String peer = address == null || address.getAddress() == null
            ? "0.0.0.0" : normalize(address.getAddress().getHostAddress().split("%", 2)[0]);
        if (!trusted.contains(peer)) return peer;
        var forwarded = request.getHeaders().get("X-Forwarded-For");
        if (forwarded == null || forwarded.size() != 1) return peer;
        try {
            return normalize(forwarded.getFirst().trim());
        } catch (IllegalArgumentException invalid) {
            return peer;
        }
    }
}
