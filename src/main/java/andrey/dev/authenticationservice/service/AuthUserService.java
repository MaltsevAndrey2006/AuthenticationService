package andrey.dev.authenticationservice.service;

import andrey.dev.authenticationservice.entity.AuthUser;
import andrey.dev.authenticationservice.entity.dto.*;
import andrey.dev.authenticationservice.enums.Role;
import andrey.dev.authenticationservice.exception.InvalidCredentialsException;
import andrey.dev.authenticationservice.exception.LoginAlreadyExistsException;
import andrey.dev.authenticationservice.mapper.AuthUserMapper;
import andrey.dev.authenticationservice.repository.AuthUserRepository;
import andrey.dev.authenticationservice.security.jwt.JwtService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.util.Objects;
import java.util.Optional;

@Service
@RequiredArgsConstructor
@Slf4j
public class AuthUserService {

    private final AuthUserRepository authUserRepository;

    private final PasswordEncoder passwordEncoder;

    private final AuthUserMapper authUserMapper;

    private final JwtService jwtService;


    private AuthUser findByCredentials(String login, String password) {
        if (Objects.isNull(login) ||
                Objects.isNull(password)) {
            log.warn("Attempted login with null credentials");
            throw new InvalidCredentialsException("Credentials cannot be null");
        }

        var authUser = authUserRepository.findByLogin(login)
                .orElseThrow(() -> {
                    log.warn("Login attempt failed: user not found for login {}", login);
                    return new InvalidCredentialsException("Invalid login or password");
                });

        if (!passwordEncoder.matches(password, authUser.getPassword())) {
            log.warn("Login attempt failed: invalid password for login {}", login);
            throw new InvalidCredentialsException("Invalid login or password");
        }
        return authUser;

    }

    public JwtAuthenticationDto refreshToken(RefreshTokenDto refreshTokenDto) {
        return Optional.ofNullable(refreshTokenDto)
                .map(RefreshTokenDto::getRefreshToken)
                .filter(jwtService::validateJwtToken)
                .filter(jwtService::isRefreshToken)
                .flatMap(token ->
                        Optional.ofNullable(jwtService.getIdFromToken(token))
                                .map(id -> jwtService.refreshBaseToken(
                                        Long.valueOf(id),
                                        Role.valueOf(jwtService.getRoleFromToken(token)),
                                        token)))
                .orElseThrow(() -> new InvalidCredentialsException("Credentials exception"));
    }

    public void registerUser(RegisterRequest registerRequest) {
        if (authUserRepository.existsByLogin(registerRequest.getLogin())) {
            throw new LoginAlreadyExistsException("Login already exists");
        }

        authUserRepository.save(authUserMapper.authUserToAuthUser(registerRequest));
    }

    public JwtAuthenticationDto login(UserCredentialsDto userCredentialsDto) {
        AuthUser authUser = findByCredentials(userCredentialsDto.getLogin(), userCredentialsDto.getPassword());
        return jwtService.generateAuthToken(authUser.getId(), authUser.getRole());
    }

    public ValidationResponse valid(TokenRequest tokenRequest) {
        boolean valid = jwtService.validateJwtToken(tokenRequest.getToken());
        Role role = Role.valueOf(jwtService.getRoleFromToken(tokenRequest.getToken()));
        Long id = Long.valueOf(jwtService.getIdFromToken(tokenRequest.getToken()));
        return new ValidationResponse(valid, role, id);
    }

    public void registerAdmin(RegisterRequest registerRequest) {
        if (authUserRepository.existsByLogin(registerRequest.getLogin())) {
            throw new DataIntegrityViolationException("Login already exists");
        }
        AuthUser authUser = authUserMapper.authUserToAuthUserAdmin(registerRequest);

        authUserRepository.save(authUser);
    }

    public void deleteUser(String login) {
        if (!authUserRepository.existsByLogin(login)) {
            throw new DataIntegrityViolationException("User not found");
        }
        authUserRepository.deleteByLogin(login);
    }

    public Page<AuthUserDto> getAllUsers(Pageable pageable) {
        return authUserRepository.findAll(pageable).map(authUserMapper::toDto);
    }

}
