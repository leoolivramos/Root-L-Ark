package io.rootl.core.exceptions;

/** Lançada quando parâmetros KDF, tamanhos declarados ou caminhos violam os limites defensivos do parser. */
public class SecurityLimitExceededException extends RootlException {
    public SecurityLimitExceededException(String message) {
        super(message);
    }
}
