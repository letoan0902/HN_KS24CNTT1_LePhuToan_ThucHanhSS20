package org.example.service;

import org.example.model.dto.request.UserLoginDTO;
import org.example.model.dto.request.UserRegisterDTO;
import org.example.model.dto.response.JwtResponse;
import org.example.model.entity.User;
import org.example.repository.UserRepository;
import org.example.security.jwt.JwtProvider;
import org.example.exception.CustomException;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.time.LocalDate;
import java.util.Map;

@Service
public class UserService {
    @Autowired
    private UserRepository userRepository;
    @Autowired
    private RoleService roleService;
    @Autowired
    private PasswordEncoder passwordEncoder;
    @Autowired
    private JwtProvider jwtProvider;

    public ResponseEntity<?> register(UserRegisterDTO userRegisterDTO) {
        User user = User
                .builder()
                .username(userRegisterDTO.getUsername())
                .password(passwordEncoder.encode(userRegisterDTO.getPassword()))
                .email(userRegisterDTO.getEmail())
                .phone(userRegisterDTO.getPhone())
                .createdAt(LocalDate.now())
                .role(roleService.findRoleByName("USER"))
                .build();
        return new ResponseEntity<>(userRepository.save(user), HttpStatus.CREATED);
    }

    public ResponseEntity<?> login(UserLoginDTO userLoginDTO) {
        User user = userRepository.findByUsername(userLoginDTO.getUsername()).orElse(null);
        if(user == null || !passwordEncoder.matches(userLoginDTO.getPassword(), user.getPassword())){
            return new ResponseEntity<>("Username or password is incorrect", HttpStatus.UNAUTHORIZED);
        }
        JwtResponse jwtResponse = JwtResponse
                .builder()
                .username(user.getUsername())
                .accessToken(jwtProvider.generateAccessToken(user))
                .refreshToken(jwtProvider.generateRefreshToken(user))
                .build();
        return new ResponseEntity<>(jwtResponse, HttpStatus.OK);
    }

    public ResponseEntity<?> refreshToken(String refreshToken) {
        String token = normalizeToken(refreshToken);
        if (token.isBlank()) {
            return new ResponseEntity<>("Refresh token is required", HttpStatus.BAD_REQUEST);
        }
        try {
            jwtProvider.validateRefreshToken(token);
            String username = jwtProvider.getUsernameFromToken(token);
            User user = userRepository.findByUsername(username).orElse(null);
            if (user == null) {
                return new ResponseEntity<>("Refresh token is invalid", HttpStatus.UNAUTHORIZED);
            }
            String accessToken = jwtProvider.generateAccessToken(user);
            return new ResponseEntity<>(Map.of("accessToken", accessToken), HttpStatus.OK);
        } catch (CustomException ex) {
            return new ResponseEntity<>(ex.getMessage(), HttpStatus.UNAUTHORIZED);
        }
    }

    public ResponseEntity<?> getCurrentUser() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication == null || !authentication.isAuthenticated()) {
            return new ResponseEntity<>("Unauthorized", HttpStatus.UNAUTHORIZED);
        }
        String username = authentication.getName();
        User user = userRepository.findByUsername(username).orElse(null);
        if (user == null) {
            return new ResponseEntity<>("User not found", HttpStatus.NOT_FOUND);
        }
        return new ResponseEntity<>(user, HttpStatus.OK);
    }

    private String normalizeToken(String token) {
        if (token == null) {
            return "";
        }
        String normalizedToken = token.trim();
        if (normalizedToken.startsWith("Bearer ")) {
            normalizedToken = normalizedToken.substring(7).trim();
        }
        if (normalizedToken.length() >= 2 && normalizedToken.startsWith("\"") && normalizedToken.endsWith("\"")) {
            normalizedToken = normalizedToken.substring(1, normalizedToken.length() - 1).trim();
        }
        return normalizedToken;
    }
}
