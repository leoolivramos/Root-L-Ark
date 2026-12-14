package io.rootl.integrity.verification;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.rootl.core.model.ObjectId;
import io.rootl.integrity.verification.ObjectRegionLayoutValidator.ObjectSpan;
import io.rootl.integrity.verification.ObjectRegionLayoutValidator.ValidationResult;
import java.util.List;
import org.junit.jupiter.api.Test;

class ObjectRegionLayoutValidatorTest {
    @Test
    void acceptsContiguousNonOverlappingSpansAndEmptyObjects() {
        List<ObjectSpan> spans = List.of(
                new ObjectSpan(ObjectId.random(), "a.bin", 200L, 100L),
                new ObjectSpan(ObjectId.random(), "empty.bin", 300L, 0L),
                new ObjectSpan(ObjectId.random(), "b.bin", 300L, 250L)
        );
        ValidationResult result = ObjectRegionLayoutValidator.validate(spans, 200L, 350L, 3);
        assertTrue(result.valid(), () -> "Unexpected errors: " + result.errors());
    }

    @Test
    void rejectsOverlappingOrOutOfBoundsOrOrphanBytes() {
        ObjectSpan s1 = new ObjectSpan(ObjectId.random(), "a.bin", 200L, 150L);
        ObjectSpan overlap = new ObjectSpan(ObjectId.random(), "b.bin", 300L, 100L);
        ValidationResult overlapResult = ObjectRegionLayoutValidator.validate(
                List.of(s1, overlap), 200L, 250L, 2);
        assertFalse(overlapResult.valid());

        ObjectSpan beforeStart = new ObjectSpan(ObjectId.random(), "early.bin", 150L, 50L);
        assertFalse(ObjectRegionLayoutValidator.validate(List.of(beforeStart), 200L, 50L, 1).valid());

        ObjectSpan valid = new ObjectSpan(ObjectId.random(), "ok.bin", 200L, 100L);
        ValidationResult orphanResult = ObjectRegionLayoutValidator.validate(List.of(valid), 200L, 120L, 1);
        assertFalse(orphanResult.valid());

        ValidationResult countMismatch = ObjectRegionLayoutValidator.validate(List.of(valid), 200L, 100L, 2);
        assertFalse(countMismatch.valid());
    }
}
