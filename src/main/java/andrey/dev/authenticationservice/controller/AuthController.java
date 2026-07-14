package andrey.dev.authenticationservice.controller;

import andrey.dev.authenticationservice.entity.dto.*;
import andrey.dev.authenticationservice.service.AuthUserService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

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
    public ResponseEntity<JwtAuthenticationDto> login(@Valid @RequestBody UserCredentialsDto credentialsDto) {
        return ResponseEntity.ok(authUserService.login(credentialsDto));
    }

    @PostMapping("/token")
    public ResponseEntity<JwtAuthenticationDto> refresh(@Valid @RequestBody RefreshTokenDto request) {
        return ResponseEntity.ok(authUserService.refreshToken(request));
    }

    @PostMapping("/validate")
    public ResponseEntity<ValidationResponse> validate(@Valid @RequestBody TokenRequest request) {
        return ResponseEntity.ok(authUserService.valid(request));
    }

    @DeleteMapping("{login}")
    public ResponseEntity<Void> deleteUser(@PathVariable String login) {
        authUserService.deleteUser(login);
        return ResponseEntity.ok().build();
    }

    @GetMapping
    public Page<AuthUserDto> getAllUsers(Pageable pageable) {
        return authUserService.getAllUsers(pageable);
    }

    @PostMapping("/admin")
    public ResponseEntity<?> registerAdmin(@Valid @RequestBody RegisterRequest request) {
        authUserService.registerAdmin(request);
        return ResponseEntity.ok().body("Admin registered successfully");
    }

}
