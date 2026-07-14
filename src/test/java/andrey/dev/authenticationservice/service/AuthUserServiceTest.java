package andrey.dev.authenticationservice.service;

import andrey.dev.authenticationservice.entity.AuthUser;
import andrey.dev.authenticationservice.entity.dto.*;
import andrey.dev.authenticationservice.enums.Role;
import andrey.dev.authenticationservice.exception.InvalidCredentialsException;
import andrey.dev.authenticationservice.mapper.AuthUserMapper;
import andrey.dev.authenticationservice.repository.AuthUserRepository;
import andrey.dev.authenticationservice.security.jwt.JwtService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class AuthUserServiceTest {

    @Mock
    private AuthUserRepository authUserRepository;

    @Mock
    private PasswordEncoder passwordEncoder;

    @Mock
    private AuthUserMapper authUserMapper;

    @Mock
    private JwtService jwtService;

    @InjectMocks
    private AuthUserService authUserService;

    private static final Long USER_ID = 1L;
    private static final String LOGIN = "testuser";
    private static final String PASSWORD = "password123";
    private static final String ENCODED_PASSWORD = "$2a$04$encodedHash";
    private static final String VALID_TOKEN = "valid.jwt.token";
    private static final String VALID_REFRESH_TOKEN = "valid.refresh.token";
    private static final Role USER_ROLE = Role.USER;
    private static final Role ADMIN_ROLE = Role.ADMIN;

    private AuthUser authUser;
    private UserCredentialsDto userCredentialsDto;
    private RegisterRequest registerRequest;
    private RefreshTokenDto refreshTokenDto;
    private TokenRequest tokenRequest;

    @BeforeEach
    void setUp() {
        authUser = new AuthUser();
        authUser.setId(USER_ID);
        authUser.setLogin(LOGIN);
        authUser.setPassword(ENCODED_PASSWORD);
        authUser.setRole(USER_ROLE);

        userCredentialsDto = new UserCredentialsDto();
        userCredentialsDto.setLogin(LOGIN);
        userCredentialsDto.setPassword(PASSWORD);

        registerRequest = new RegisterRequest();
        registerRequest.setLogin(LOGIN);
        registerRequest.setPassword(PASSWORD);

        refreshTokenDto = new RefreshTokenDto();
        refreshTokenDto.setRefreshToken(VALID_REFRESH_TOKEN);

        tokenRequest = new TokenRequest();
        tokenRequest.setToken(VALID_TOKEN);
    }

    @Test
    void login_ShouldReturnJwtAuthenticationDto_WhenCredentialsAreValid() {
        JwtAuthenticationDto expectedResponse = new JwtAuthenticationDto();
        expectedResponse.setToken(VALID_TOKEN);
        expectedResponse.setRefreshToken(VALID_REFRESH_TOKEN);

        when(authUserRepository.findByLogin(LOGIN)).thenReturn(Optional.of(authUser));
        when(passwordEncoder.matches(PASSWORD, ENCODED_PASSWORD)).thenReturn(true);
        when(jwtService.generateAuthToken(USER_ID, USER_ROLE)).thenReturn(expectedResponse);

        JwtAuthenticationDto result = authUserService.login(userCredentialsDto);

        assertThat(result).isEqualTo(expectedResponse);
        verify(authUserRepository).findByLogin(LOGIN);
        verify(passwordEncoder).matches(PASSWORD, ENCODED_PASSWORD);
        verify(jwtService).generateAuthToken(USER_ID, USER_ROLE);
    }

    @Test
    void login_ShouldThrowInvalidCredentialsException_WhenLoginNotFound() {
        when(authUserRepository.findByLogin(LOGIN)).thenReturn(Optional.empty());

        assertThatThrownBy(() -> authUserService.login(userCredentialsDto))
                .isInstanceOf(InvalidCredentialsException.class)
                .hasMessage("Invalid login or password");

        verify(authUserRepository).findByLogin(LOGIN);
        verify(passwordEncoder, never()).matches(any(), any());
        verify(jwtService, never()).generateAuthToken(any(), any());
    }

    @Test
    void login_ShouldThrowInvalidCredentialsException_WhenPasswordIsInvalid() {
        when(authUserRepository.findByLogin(LOGIN)).thenReturn(Optional.of(authUser));
        when(passwordEncoder.matches(PASSWORD, ENCODED_PASSWORD)).thenReturn(false);

        assertThatThrownBy(() -> authUserService.login(userCredentialsDto))
                .isInstanceOf(InvalidCredentialsException.class)
                .hasMessage("Invalid login or password");

        verify(authUserRepository).findByLogin(LOGIN);
        verify(passwordEncoder).matches(PASSWORD, ENCODED_PASSWORD);
        verify(jwtService, never()).generateAuthToken(any(), any());
    }

    @Test
    void login_ShouldThrowInvalidCredentialsException_WhenLoginIsNull() {
        userCredentialsDto.setLogin(null);

        assertThatThrownBy(() -> authUserService.login(userCredentialsDto))
                .isInstanceOf(InvalidCredentialsException.class)
                .hasMessage("Credentials cannot be null");

        verify(authUserRepository, never()).findByLogin(any());
    }

    @Test
    void login_ShouldThrowInvalidCredentialsException_WhenPasswordIsNull() {
        userCredentialsDto.setPassword(null);

        assertThatThrownBy(() -> authUserService.login(userCredentialsDto))
                .isInstanceOf(InvalidCredentialsException.class)
                .hasMessage("Credentials cannot be null");
    }

    @Test
    void registerUser_ShouldSaveUser_WhenLoginDoesNotExist() {
        when(authUserRepository.existsByLogin(LOGIN)).thenReturn(false);
        when(authUserMapper.authUserToAuthUser(registerRequest)).thenReturn(authUser);

        authUserService.registerUser(registerRequest);

        verify(authUserRepository).existsByLogin(LOGIN);
        verify(authUserMapper).authUserToAuthUser(registerRequest);
        verify(authUserRepository).save(authUser);
    }

    @Test
    void registerUser_ShouldThrowDataIntegrityViolationException_WhenLoginAlreadyExists() {
        when(authUserRepository.existsByLogin(LOGIN)).thenReturn(true);

        assertThatThrownBy(() -> authUserService.registerUser(registerRequest))
                .isInstanceOf(DataIntegrityViolationException.class)
                .hasMessage("Login already exists");

        verify(authUserRepository).existsByLogin(LOGIN);
        verify(authUserMapper, never()).authUserToAuthUser(any());
        verify(authUserRepository, never()).save(any());
    }

    @Test
    void refreshToken_ShouldReturnNewJwtAuthenticationDto_WhenRefreshTokenIsValid() {
        JwtAuthenticationDto expectedResponse = new JwtAuthenticationDto();
        expectedResponse.setToken(VALID_TOKEN);
        expectedResponse.setRefreshToken(VALID_REFRESH_TOKEN);

        when(jwtService.validateJwtToken(VALID_REFRESH_TOKEN)).thenReturn(true);
        when(jwtService.isRefreshToken(VALID_REFRESH_TOKEN)).thenReturn(true);
        when(jwtService.getIdFromToken(VALID_REFRESH_TOKEN)).thenReturn(USER_ID.toString());
        when(jwtService.getRoleFromToken(VALID_REFRESH_TOKEN)).thenReturn(USER_ROLE.name());
        when(jwtService.refreshBaseToken(eq(USER_ID), eq(USER_ROLE), eq(VALID_REFRESH_TOKEN)))
                .thenReturn(expectedResponse);

        JwtAuthenticationDto result = authUserService.refreshToken(refreshTokenDto);

        assertThat(result).isEqualTo(expectedResponse);
        verify(jwtService).validateJwtToken(VALID_REFRESH_TOKEN);
        verify(jwtService).getIdFromToken(VALID_REFRESH_TOKEN);
        verify(jwtService).getRoleFromToken(VALID_REFRESH_TOKEN);
        verify(jwtService).refreshBaseToken(USER_ID, USER_ROLE, VALID_REFRESH_TOKEN);
    }

    @Test
    void refreshToken_ShouldThrowInvalidCredentialsException_WhenRefreshTokenDtoIsNull() {
        assertThatThrownBy(() -> authUserService.refreshToken(null))
                .isInstanceOf(InvalidCredentialsException.class)
                .hasMessage("Credentials exception");

        verify(jwtService, never()).validateJwtToken(any());
    }

    @Test
    void refreshToken_ShouldThrowInvalidCredentialsException_WhenRefreshTokenIsNull() {
        refreshTokenDto.setRefreshToken(null);

        assertThatThrownBy(() -> authUserService.refreshToken(refreshTokenDto))
                .isInstanceOf(InvalidCredentialsException.class)
                .hasMessage("Credentials exception");

        verify(jwtService, never()).validateJwtToken(any());
    }

    @Test
    void refreshToken_ShouldThrowInvalidCredentialsException_WhenRefreshTokenIsInvalid() {
        refreshTokenDto.setRefreshToken("invalid.token");
        when(jwtService.validateJwtToken("invalid.token")).thenReturn(false);

        assertThatThrownBy(() -> authUserService.refreshToken(refreshTokenDto))
                .isInstanceOf(InvalidCredentialsException.class)
                .hasMessage("Credentials exception");

        verify(jwtService).validateJwtToken("invalid.token");
        verify(jwtService, never()).getIdFromToken(any());
    }

    @Test
    void refreshToken_ShouldThrowInvalidCredentialsException_WhenIdFromTokenIsNull() {
        when(jwtService.validateJwtToken(VALID_REFRESH_TOKEN)).thenReturn(true);
        when(jwtService.isRefreshToken(VALID_REFRESH_TOKEN)).thenReturn(true);
        when(jwtService.getIdFromToken(VALID_REFRESH_TOKEN)).thenReturn(null);

        assertThatThrownBy(() -> authUserService.refreshToken(refreshTokenDto))
                .isInstanceOf(InvalidCredentialsException.class)
                .hasMessage("Credentials exception");

        verify(jwtService).validateJwtToken(VALID_REFRESH_TOKEN);
        verify(jwtService).getIdFromToken(VALID_REFRESH_TOKEN);
        verify(jwtService, never()).getRoleFromToken(any());
    }

    @Test
    void refreshToken_ShouldHandleAdminRoleCorrectly() {
        JwtAuthenticationDto expectedResponse = new JwtAuthenticationDto();
        expectedResponse.setToken(VALID_TOKEN);
        expectedResponse.setRefreshToken(VALID_REFRESH_TOKEN);

        when(jwtService.validateJwtToken(VALID_REFRESH_TOKEN)).thenReturn(true);
        when(jwtService.isRefreshToken(VALID_REFRESH_TOKEN)).thenReturn(true);
        when(jwtService.getIdFromToken(VALID_REFRESH_TOKEN)).thenReturn(USER_ID.toString());
        when(jwtService.getRoleFromToken(VALID_REFRESH_TOKEN)).thenReturn(ADMIN_ROLE.name());
        when(jwtService.refreshBaseToken(eq(USER_ID), eq(ADMIN_ROLE), eq(VALID_REFRESH_TOKEN)))
                .thenReturn(expectedResponse);

        JwtAuthenticationDto result = authUserService.refreshToken(refreshTokenDto);

        assertThat(result).isEqualTo(expectedResponse);
        verify(jwtService).getRoleFromToken(VALID_REFRESH_TOKEN);
        verify(jwtService).refreshBaseToken(USER_ID, ADMIN_ROLE, VALID_REFRESH_TOKEN);
    }

    @Test
    void valid_ShouldReturnValidationResponse_WhenTokenIsValid() {
        ValidationResponse expectedResponse = new ValidationResponse(true, USER_ROLE, USER_ID);

        when(jwtService.validateJwtToken(VALID_TOKEN)).thenReturn(true);
        when(jwtService.getRoleFromToken(VALID_TOKEN)).thenReturn(USER_ROLE.name());
        when(jwtService.getIdFromToken(VALID_TOKEN)).thenReturn(USER_ID.toString());

        ValidationResponse result = authUserService.valid(tokenRequest);

        assertThat(result.isValid()).isTrue();
        assertThat(result.getRole()).isEqualTo(USER_ROLE);
        assertThat(result.getId()).isEqualTo(USER_ID);
        verify(jwtService).validateJwtToken(VALID_TOKEN);
        verify(jwtService).getRoleFromToken(VALID_TOKEN);
        verify(jwtService).getIdFromToken(VALID_TOKEN);
    }

    @Test
    void valid_ShouldReturnValidationResponseWithFalse_WhenTokenIsInvalid() {
        tokenRequest.setToken("invalid.token");

        when(jwtService.validateJwtToken("invalid.token")).thenReturn(false);
        when(jwtService.getRoleFromToken("invalid.token")).thenReturn(USER_ROLE.name());
        when(jwtService.getIdFromToken("invalid.token")).thenReturn(USER_ID.toString());

        ValidationResponse result = authUserService.valid(tokenRequest);

        assertThat(result.isValid()).isFalse();
        assertThat(result.getRole()).isEqualTo(USER_ROLE);
        assertThat(result.getId()).isEqualTo(USER_ID);
        verify(jwtService).validateJwtToken("invalid.token");
        verify(jwtService).getRoleFromToken("invalid.token");
        verify(jwtService).getIdFromToken("invalid.token");
    }
}