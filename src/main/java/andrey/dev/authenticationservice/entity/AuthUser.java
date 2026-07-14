package andrey.dev.authenticationservice.entity;

import andrey.dev.authenticationservice.enums.Role;
import jakarta.persistence.*;
import lombok.Data;

@Entity
@Table(name = "auth_credentials")
@Data
public class AuthUser {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "login", unique = true, nullable = false)
    private String login;

    @Column(name = "password", nullable = false)
    private String password;

    @Enumerated(EnumType.STRING)
    @Column(name = "role", nullable = false)
    private Role role;

}
