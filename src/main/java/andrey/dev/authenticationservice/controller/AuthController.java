package andrey.dev.authenticationservice.controller;

import andrey.dev.authenticationservice.entity.dto.*;
import andrey.dev.authenticationservice.service.AuthUserService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequiredArgsConstructor
@RequestMapping("api/v1/auth")
public class AuthController {

    private final AuthUserService authUserService;


    @PostMapping("/register")
    public ResponseEntity<?> register(@Valid @RequestBody RegisterRequest request) {
        authUserService.registerUser(request);
        return ResponseEntity.ok().body("User registered successfully");
    }

    @PostMapping("/login")
    public ResponseEntity<JwtAuthenticationDto> login(@RequestBody UserCredentialsDto credentialsDto) {
        return ResponseEntity.ok(authUserService.login(credentialsDto));
    }

    @PostMapping("/token")
    public ResponseEntity<JwtAuthenticationDto> refresh(@RequestBody RefreshTokenDto request) {
        return ResponseEntity.ok(authUserService.refreshToken(request));
    }

    @PostMapping("/validate")
    public ResponseEntity<ValidationResponse> validate(@RequestBody TokenRequest request) {
        return ResponseEntity.ok(authUserService.valid(request));
    }

}
