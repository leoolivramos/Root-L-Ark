package io.rootl.core.exceptions;

/** Sinaliza falha na autenticação criptográfica, seja por senha incorreta ou por adulteração no texto cifrado ou no AAD. */
public class AuthenticationFailedException extends RootlException {
    public AuthenticationFailedException(String message) {
        super(message);
    }

    public AuthenticationFailedException(String message, Throwable cause) {
        super(message, cause);
    }
}
