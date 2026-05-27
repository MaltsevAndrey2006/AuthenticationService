package andrey.dev.authenticationservice.entity.dto;

import andrey.dev.authenticationservice.enums.Role;
import lombok.Data;


@Data
public class AuthUserDto {
    private Long id;

    private String login;

    private Role role;
}
