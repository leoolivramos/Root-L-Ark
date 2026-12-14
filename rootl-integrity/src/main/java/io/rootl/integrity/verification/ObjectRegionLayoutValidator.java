package io.rootl.integrity.verification;

import io.rootl.core.model.ObjectId;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;

/**
 * Validates that object byte spans reside strictly within the container's OBJECT REGION,
 * do not overlap, match the footer object count, and cover the region without orphan bytes.
 */
public final class ObjectRegionLayoutValidator {
    public record ObjectSpan(ObjectId objectId, String relativePath, long offset, long encodedBytes) {
        public ObjectSpan {
            Objects.requireNonNull(objectId, "objectId must not be null");
            Objects.requireNonNull(relativePath, "relativePath must not be null");
            if (offset < 0 || encodedBytes < 0) {
                throw new IllegalArgumentException("offset and encodedBytes must be non-negative");
            }
        }
    }

    public record ValidationResult(boolean valid, List<String> errors) {
        public ValidationResult {
            errors = List.copyOf(errors);
        }
    }

    private ObjectRegionLayoutValidator() {
    }

    public static ValidationResult validate(
            List<ObjectSpan> spans,
            long objectRegionStart,
            long objectRegionLength,
            int footerObjectCount
    ) {
        Objects.requireNonNull(spans, "spans must not be null");
        if (objectRegionStart < 0 || objectRegionLength < 0) {
            throw new IllegalArgumentException("objectRegionStart and objectRegionLength must be non-negative");
        }

        List<String> errors = new ArrayList<>();
        if (footerObjectCount != spans.size()) {
            errors.add("Footer objectCount (" + footerObjectCount + ") does not match manifest entries ("
                    + spans.size() + ")");
        }

        long objectRegionEnd;
        try {
            objectRegionEnd = Math.addExact(objectRegionStart, objectRegionLength);
        } catch (ArithmeticException ex) {
            errors.add("Object region bounds overflow 64-bit range");
            return new ValidationResult(false, errors);
        }

        long totalEncoded = 0L;
        List<ObjectSpan> sorted = spans.stream()
                .sorted(Comparator.comparingLong(ObjectSpan::offset).thenComparingLong(ObjectSpan::encodedBytes))
                .toList();

        long previousEnd = objectRegionStart;
        for (ObjectSpan span : sorted) {
            if (span.offset() < objectRegionStart) {
                errors.add("Object '" + span.relativePath() + "' starts before OBJECT REGION ("
                        + span.offset() + " < " + objectRegionStart + ")");
            }
            long spanEnd;
            try {
                spanEnd = Math.addExact(span.offset(), span.encodedBytes());
            } catch (ArithmeticException ex) {
                errors.add("Object '" + span.relativePath() + "' byte range overflows");
                continue;
            }
            if (spanEnd > objectRegionEnd) {
                errors.add("Object '" + span.relativePath() + "' extends past OBJECT REGION ("
                        + spanEnd + " > " + objectRegionEnd + ")");
            }
            if (span.offset() < previousEnd) {
                errors.add("Object '" + span.relativePath() + "' overlaps preceding object region at offset "
                        + span.offset());
            }
            if (spanEnd > previousEnd) {
                previousEnd = spanEnd;
            }
            try {
                totalEncoded = Math.addExact(totalEncoded, span.encodedBytes());
            } catch (ArithmeticException ex) {
                errors.add("Total encoded object bytes overflow 64-bit range");
                return new ValidationResult(false, errors);
            }
        }

        if (totalEncoded != objectRegionLength) {
            errors.add("OBJECT REGION length mismatch: encoded objects sum to " + totalEncoded
                    + " bytes, footer/file region is " + objectRegionLength + " bytes");
        }

        return new ValidationResult(errors.isEmpty(), errors);
    }
}
