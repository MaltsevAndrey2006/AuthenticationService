package andrey.dev.authenticationservice.exception;

public class LoginAlreadyExistsException extends RuntimeException {
    public LoginAlreadyExistsException(String message) {
        super(message);
    }

    public LoginAlreadyExistsException() {
    }
}
