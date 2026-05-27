package andrey.dev.authenticationservice.security.jwt;

import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@Service
@Slf4j
public class RefreshTokenBlacklistService {

    private final Map<String, LocalDateTime> blacklistedTokens = new ConcurrentHashMap<>();

    public void blacklistToken(String token) {
        blacklistedTokens.put(token, LocalDateTime.now().plusMinutes(60));
        log.debug("Token blacklisted");
    }

    public boolean isTokenBlacklisted(String token) {
        LocalDateTime expiryTime = blacklistedTokens.get(token);

        if (expiryTime == null) {
            return false;
        }

        if (expiryTime.isBefore(LocalDateTime.now())) {
            blacklistedTokens.remove(token);
            return false;
        }

        return true;
    }
}