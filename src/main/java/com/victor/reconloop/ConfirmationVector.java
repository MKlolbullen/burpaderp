package com.victor.reconloop;

/**
 * The specific mechanism by which an active finding was confirmed.
 *
 * <p>Carried as structured data on {@link ActiveTestEngine.ActiveFinding} so the Nuclei PoC builder can
 * decide — from an enum, not a substring of the human-readable evidence — whether a finding is reproducible
 * by an in-band matcher and which matcher reproduces it. Classes with a single confirmation mechanism, and
 * classes whose PoC is not keyed on the vector, do not carry one (their {@code Confirmation} is null).
 *
 * <p>Gating on this instead of parsing the display prose is what keeps the two sides from silently
 * desyncing: rewording a finding's evidence can no longer change which PoCs are emitted.
 */
enum ConfirmationVector {
    /** SQLi confirmed by a database error signature that appeared only after injection. In-band reproducible. */
    SQL_ERROR,
    /** SQLi confirmed by boolean-based blind differencing. Not reproduced by an in-band body matcher. */
    SQL_BOOLEAN,
    /** SQLi confirmed by time-based blind timing. Not reproduced by an in-band body matcher. */
    SQL_TIME,
    /** NoSQLi confirmed by a datastore error signature that appeared only after injection. In-band reproducible. */
    NOSQL_ERROR,
    /**
     * SSTI confirmed by arithmetic evaluation, in any template family. Reproduced by re-firing the exact
     * confirming payload and matching the invariant product marker the evaluation emits — which every
     * evaluating family produces — so the family itself does not need to be distinguished here.
     */
    SSTI_EVAL
}
