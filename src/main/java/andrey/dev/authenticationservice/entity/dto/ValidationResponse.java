package andrey.dev.authenticationservice.entity.dto;

import andrey.dev.authenticationservice.enums.Role;
import lombok.AllArgsConstructor;
import lombok.Data;

@Data
@AllArgsConstructor
public class ValidationResponse {
    private boolean valid;
    private Role role;
    private Long id;
}
