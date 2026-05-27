package andrey.dev.authenticationservice.security;

import andrey.dev.authenticationservice.repository.AuthUserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class CustomUserServiceImpl implements UserDetailsService {

    private final AuthUserRepository authUserRepository;

    @Override
    public CustomUserDetails loadUserByUsername(String Id) throws UsernameNotFoundException {
        return authUserRepository.findById(Long.valueOf(Id)
        ).map(CustomUserDetails::new).orElseThrow(() -> new UsernameNotFoundException(Id));
    }
}
