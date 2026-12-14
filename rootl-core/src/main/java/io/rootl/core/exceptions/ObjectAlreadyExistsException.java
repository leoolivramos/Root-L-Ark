package io.rootl.core.exceptions;

/** Lançada ao tentar adicionar um objeto cujo caminho relativo já existe sem permissão de substituição. */
public class ObjectAlreadyExistsException extends RootlException {
    public ObjectAlreadyExistsException(String message) {
        super(message);
    }
}
