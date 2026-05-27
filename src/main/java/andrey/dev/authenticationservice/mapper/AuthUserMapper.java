package andrey.dev.authenticationservice.mapper;

import andrey.dev.authenticationservice.entity.AuthUser;
import andrey.dev.authenticationservice.entity.dto.AuthUserDto;
import andrey.dev.authenticationservice.entity.dto.RegisterRequest;
import andrey.dev.authenticationservice.enums.Role;
import org.mapstruct.Mapper;
import org.mapstruct.Mapping;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.crypto.password.PasswordEncoder;

@Mapper(componentModel = "spring", imports = {Role.class})
public abstract class AuthUserMapper {
    @Autowired
    PasswordEncoder passwordEncoder;

    @Mapping(target = "password", expression = "java(passwordEncoder.encode(registerRequest.getPassword()))")
    @Mapping(target = "role", expression = "java(Role.USER)")
    public abstract AuthUser authUserToAuthUser(RegisterRequest registerRequest);

    @Mapping(target = "password", expression = "java(passwordEncoder.encode(registerRequest.getPassword()))")
    @Mapping(target = "role", expression = "java(Role.ADMIN)")
    public abstract AuthUser authUserToAuthUserAdmin(RegisterRequest registerRequest);

    public abstract AuthUserDto toDto(AuthUser authUser);

}
