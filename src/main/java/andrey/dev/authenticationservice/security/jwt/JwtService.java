package andrey.dev.authenticationservice.security.jwt;

import andrey.dev.authenticationservice.entity.dto.JwtAuthenticationDto;
import andrey.dev.authenticationservice.enums.Role;
import andrey.dev.authenticationservice.exception.InvalidCredentialsException;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import jakarta.annotation.PostConstruct;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.util.Base64;
import java.util.Date;

@Service
@Slf4j
@RequiredArgsConstructor
public class JwtService {

    @Value("${jwt.private-key}")
    private String privateKeyBase64;

    @Value("${jwt.public-key}")
    private String publicKeyBase64;

    private PrivateKey privateKey;
    private PublicKey publicKey;

    private final RefreshTokenBlacklistService refreshTokenBlacklistService;

    @PostConstruct
    public void init() throws Exception {
        byte[] privateBytes = Base64.getDecoder().decode(privateKeyBase64);
        PKCS8EncodedKeySpec privateSpec = new PKCS8EncodedKeySpec(privateBytes);
        KeyFactory privateKeyFactory = KeyFactory.getInstance("RSA");
        privateKey = privateKeyFactory.generatePrivate(privateSpec);

        byte[] publicBytes = Base64.getDecoder().decode(publicKeyBase64);
        X509EncodedKeySpec publicSpec = new X509EncodedKeySpec(publicBytes);
        KeyFactory publicKeyFactory = KeyFactory.getInstance("RSA");
        publicKey = publicKeyFactory.generatePublic(publicSpec);
    }

    public JwtAuthenticationDto generateAuthToken(Long id, Role role) {
        JwtAuthenticationDto jwtDto = new JwtAuthenticationDto();
        jwtDto.setToken(generateJwtToken(id, role));
        jwtDto.setRefreshToken(generateRefreshJwtToken(id, role));
        return jwtDto;
    }

    public JwtAuthenticationDto refreshBaseToken(Long id, Role role, String oldRefreshToken) {
        if (refreshTokenBlacklistService.isTokenBlacklisted(oldRefreshToken)) {
            log.warn("Blacklisted refresh token used by user: {}", id);
            throw new InvalidCredentialsException("Refresh token revoked");
        }

        if (!validateJwtToken(oldRefreshToken)) {
            throw new InvalidCredentialsException("Invalid refresh token");
        }

        if (!isRefreshToken(oldRefreshToken)) {
            throw new InvalidCredentialsException("Invalid token type");
        }

        refreshTokenBlacklistService.blacklistToken(oldRefreshToken);
        log.info("Refresh token blacklisted for user: {}", id);

        JwtAuthenticationDto jwtDto = new JwtAuthenticationDto();
        jwtDto.setToken(generateJwtToken(id, role));
        jwtDto.setRefreshToken(generateRefreshJwtToken(id, role));
        return jwtDto;
    }

    public String getIdFromToken(String token) {
        Claims claims = Jwts.parser()
                .verifyWith(publicKey)
                .build().parseSignedClaims(token)
                .getPayload();
        return claims.getSubject();
    }


    public String getRoleFromToken(String token) {
        Claims claims = Jwts.parser()
                .verifyWith(publicKey)
                .build().parseSignedClaims(token)
                .getPayload();
        return claims.get("role", String.class);
    }

    private String generateJwtToken(Long id, Role role) {
        Date date = Date.from(LocalDateTime.now().plusMinutes(10).atZone(ZoneId.systemDefault()).toInstant());
        return Jwts.builder()
                .subject(String.valueOf(id))
                .expiration(date)
                .claim("type", "ACCESS")
                .claim("role", role.name())
                .signWith(privateKey, Jwts.SIG.RS256)
                .compact();
    }

    private String generateRefreshJwtToken(Long id, Role role) {
        Date date = Date.from(LocalDateTime.now().plusMinutes(60).atZone(ZoneId.systemDefault()).toInstant());
        return Jwts.builder()
                .subject(String.valueOf(id))
                .expiration(date)
                .claim("type", "REFRESH")
                .claim("role", role.name())
                .signWith(privateKey, Jwts.SIG.RS256)
                .compact();
    }


    public boolean validateJwtToken(String token) {
        Jwts.parser()
                .verifyWith(publicKey)
                .build()
                .parseSignedClaims(token)
                .getPayload();
        return true;
    }

    public boolean isRefreshToken(String token) {
        try {
            String type = Jwts.parser()
                    .verifyWith(publicKey)
                    .build()
                    .parseSignedClaims(token)
                    .getPayload()
                    .get("type", String.class);
            return "REFRESH".equals(type);
        } catch (Exception e) {
            return false;
        }
    }




}
