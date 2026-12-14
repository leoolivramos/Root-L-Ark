package io.rootl.core.exceptions;

/** Thrown when a requested object path does not exist in the container manifest. */
public class ObjectNotFoundException extends RootlException {
    public ObjectNotFoundException(String message) {
        super(message);
    }
}
