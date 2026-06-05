package org.example.security.jwt;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.MalformedJwtException;
import io.jsonwebtoken.UnsupportedJwtException;
import io.jsonwebtoken.security.Keys;
import io.jsonwebtoken.security.SignatureException;
import org.example.exception.CustomException;
import org.example.model.entity.User;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import javax.crypto.SecretKey;
import java.util.Date;

@Component

public class JwtProvider {
    @Value("${jwt.secret}")
    private String secret;


    public String generateAccessToken(User  user) {
        SecretKey key = Keys.hmacShaKeyFor(secret.getBytes());
        Date exp = new Date(new Date().getTime() + 300_000L);

       return  Jwts
                .builder()
                .subject(user.getUsername())
                .claim("role", user.getRole().getRoleName())
                .claim("type", "access")
                .expiration(exp)
                .issuedAt(new Date())
                .signWith(key)
                .compact();
    }

    public String generateRefreshToken(User  user) {
        SecretKey key = Keys.hmacShaKeyFor(secret.getBytes());
        Date exp = new Date(new Date().getTime() + (86_400_000L * 30));

        return  Jwts
                .builder()
                .subject(user.getUsername())
                .claim("type", "refresh")
                .expiration(exp)
                .issuedAt(new Date())
                .signWith(key)
                .compact();
    }

    public boolean validateJwtToken(String token) {
        try {
            return getClaimsFromToken(token) != null;
        }catch (ExpiredJwtException ex){
            throw new CustomException("Token đã hết hạn");
        }catch (SignatureException ex){
            throw new CustomException("Token không hợp lệ");
        }catch (MalformedJwtException ex){
            throw new CustomException("Token không đúng định dạng");
        }catch (UnsupportedJwtException | IllegalArgumentException ex){
            throw new CustomException("Token không hợp lệ");
        }
    }

    public boolean validateRefreshToken(String token) {
        validateJwtToken(token);
        String tokenType = getClaimsFromToken(token).get("type", String.class);
        if (!"refresh".equals(tokenType)) {
            throw new CustomException("Refresh Token không hợp lệ");
        }
        return true;
    }

    public String getUsernameFromToken(String token) {
         return getClaimsFromToken(token).getSubject();
    }

    public String getRoleFromToken(String token) {
        return getClaimsFromToken(token).get("role").toString();
    }

    private Claims getClaimsFromToken(String token) {
        SecretKey key = Keys.hmacShaKeyFor(secret.getBytes());
        return Jwts.parser().verifyWith(key).build().parseSignedClaims(token).getPayload();
    }

}
