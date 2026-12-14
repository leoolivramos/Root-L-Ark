package io.rootl.core.exceptions;

/** Lançada quando o caminho de objeto solicitado não existe no manifesto do contêiner. */
public class ObjectNotFoundException extends RootlException {
    public ObjectNotFoundException(String message) {
        super(message);
    }
}
