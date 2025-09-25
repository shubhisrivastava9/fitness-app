package com.fitness.gateway;

import com.fitness.gateway.user.RegisterRequest;
import com.fitness.gateway.user.UserService;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
@Component

@RequiredArgsConstructor
public class KeycloakUserSyncFilter implements WebFilter {
    private static final Logger log = LoggerFactory.getLogger(KeycloakUserSyncFilter.class);
    private final UserService userService;

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        String token = exchange.getRequest().getHeaders().getFirst("Authorization");

        if (token == null || token.isBlank()) {
            log.debug("[KeycloakUserSyncFilter] No token found, skipping user sync.");
            return chain.filter(exchange);
        }

        RegisterRequest registerRequest = getUserDetails(token);
        if (registerRequest == null) {
            log.warn("[KeycloakUserSyncFilter] Failed to parse token, cannot register user.");
            return chain.filter(exchange);
        }

        String userId = exchange.getRequest().getHeaders().getFirst("X-User-ID");
        if (userId == null) {
            userId = registerRequest.getKeycloakId();
        }

        if (userId == null || userId.isBlank()) {
            log.warn("[KeycloakUserSyncFilter] No userId found in token, skipping sync.");
            return chain.filter(exchange);
        }

        String finalUserId = userId;

        return userService.validateUser(finalUserId)
                .doOnSubscribe(s -> log.debug("[KeycloakUserSyncFilter] Validating user {}", finalUserId))
                .onErrorResume(ex -> {
                    log.error("[KeycloakUserSyncFilter] Error while validating user {}: {}", finalUserId, ex.toString());
                    return Mono.just(false); // fallback: treat as user doesn't exist
                })
                .flatMap(exist -> {
                    if (!exist) {
                        log.info("[KeycloakUserSyncFilter] User {} does not exist, registering...", finalUserId);
                        return userService.registerUser(registerRequest)
                                .doOnSuccess(response -> log.info("[KeycloakUserSyncFilter] User {} registered successfully", finalUserId))
                                .doOnError(error -> log.error("[KeycloakUserSyncFilter] Failed to register user {}: {}", finalUserId, error.toString()))
                                .onErrorResume(err -> {
                                    // Prevent filter chain from breaking if registration fails
                                    log.warn("[KeycloakUserSyncFilter] Continuing request despite registration failure.");
                                    return Mono.empty();
                                })
                                .then();
                    } else {
                        log.debug("[KeycloakUserSyncFilter] User {} already exists, skipping registration.", finalUserId);
                        return Mono.empty();
                    }
                })
                .then(Mono.defer(() -> {
                    // Always forward request to next filter in chain
                    ServerHttpRequest mutatedRequest = exchange.getRequest().mutate()
                            .header("X-User-ID", finalUserId)
                            .build();
                    return chain.filter(exchange.mutate().request(mutatedRequest).build());
                }));
    }

    private RegisterRequest getUserDetails(String token) {
        try {
            String tokenWithoutBearer = token.replace("Bearer ", "").trim();
            SignedJWT signedJWT = SignedJWT.parse(tokenWithoutBearer);
            JWTClaimsSet claims = signedJWT.getJWTClaimsSet();

            RegisterRequest registerRequest = new RegisterRequest();
            registerRequest.setEmail(claims.getStringClaim("email"));
            registerRequest.setKeycloakId(claims.getStringClaim("sub"));
            registerRequest.setPassword("dummy@123123");
            registerRequest.setFirstName(claims.getStringClaim("given_name"));
            registerRequest.setLastName(claims.getStringClaim("family_name"));

            log.debug("[KeycloakUserSyncFilter] Extracted user details from token: email={}, keycloakId={}",
                    registerRequest.getEmail(), registerRequest.getKeycloakId());

            return registerRequest;
        } catch (Exception e) {
            log.error("[KeycloakUserSyncFilter] Error parsing JWT token: {}", e.getMessage(), e);
            return null;
        }
    }
}
