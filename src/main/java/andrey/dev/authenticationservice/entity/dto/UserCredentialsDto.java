package andrey.dev.authenticationservice.entity.dto;

import lombok.Data;

@Data
public class UserCredentialsDto {
    private String login;
    private String password;
}
