package andrey.dev.authenticationservice.repository;

import andrey.dev.authenticationservice.entity.AuthUser;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;

@Repository
public interface AuthUserRepository extends JpaRepository<AuthUser, Long> {
    Optional<AuthUser> findByLogin(String login);

    boolean existsByLogin(String login);

    void deleteByLogin(String login);
}
