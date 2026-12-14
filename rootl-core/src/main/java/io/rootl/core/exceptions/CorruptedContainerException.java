package io.rootl.core.exceptions;

/** Indica que a integridade estrutural do contêiner ou a verificação pela árvore de Merkle falhou. */
public class CorruptedContainerException extends RootlException {
    public CorruptedContainerException(String message) {
        super(message);
    }
}
