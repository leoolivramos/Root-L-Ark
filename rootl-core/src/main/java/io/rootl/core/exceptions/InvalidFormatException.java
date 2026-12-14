package io.rootl.core.exceptions;

/** Lançada quando os bytes ou fluxos do contêiner fogem da especificação binária `.rootl`. */
public class InvalidFormatException extends RootlException {
    public InvalidFormatException(String message) {
        super(message);
    }
}
