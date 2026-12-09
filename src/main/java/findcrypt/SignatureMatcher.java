package findcrypt;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Finds every occurrence of a set of signatures in a byte buffer in one pass.
 * <p>
 * Each signature is indexed by one {@value #ANCHOR_LENGTH}-byte window of its
 * own, its anchor. The scan looks every position up in that index and compares
 * a whole signature only where its anchor is seen, so its cost does not grow
 * with the number or the length of the signatures.
 * <p>
 * The anchor is the most varied window of the signature, not simply its first
 * bytes. Many constants start with a run of zeros or of 0xFF, and so does a
 * lot of memory: padding, erased flash, unused tables. Anchored on their first
 * bytes, those constants would be compared at every byte of such a region.
 * <p>
 * This class knows nothing about Ghidra; it only sees bytes.
 */
final class SignatureMatcher {

	/** Number of bytes in the window a signature is indexed by. */
	static final int ANCHOR_LENGTH = CryptSignature.MIN_LENGTH;

	private static final int SLOT_BITS = 16;

	/** Receives each match as it is found. */
	interface Listener {
		/**
		 * @param signature the signature that matched
		 * @param offset    where it starts in the searched buffer
		 */
		void matched(CryptSignature signature, int offset);
	}

	/**
	 * A signature together with where its anchor lies in it.
	 *
	 * @param order the position of the signature in the constructor argument
	 */
	private record Anchored(CryptSignature signature, int order, int anchorOffset) {
	}

	/** A match waiting to be reported. */
	private record Match(int offset, Anchored anchored) {
	}

	private static final Comparator<Match> BY_OFFSET_THEN_ORDER = Comparator
			.comparingInt(Match::offset)
			.thenComparingInt(match -> match.anchored().order());

	private final Map<Integer, List<Anchored>> byAnchor = new HashMap<>();

	/**
	 * Whether some anchor falls into a given slot. Rules out nearly every position
	 * with one array read, before the map is consulted.
	 */
	private final boolean[] slotHasAnchor = new boolean[1 << SLOT_BITS];

	private int maxLength;
	private int maxAnchorOffset;

	SignatureMatcher(Collection<CryptSignature> signatures) {
		int order = 0;
		for (CryptSignature signature : signatures) {
			byte[] bytes = signature.getBytes();
			if (bytes.length < ANCHOR_LENGTH) {
				throw new IllegalArgumentException("Signature " + signature.getName() +
					" is shorter than " + ANCHOR_LENGTH + " bytes");
			}
			int anchorOffset = chooseAnchor(bytes);
			int anchor = windowAt(bytes, anchorOffset);
			byAnchor.computeIfAbsent(anchor, k -> new ArrayList<>())
					.add(new Anchored(signature, order++, anchorOffset));
			slotHasAnchor[slotOf(anchor)] = true;
			maxLength = Math.max(maxLength, bytes.length);
			maxAnchorOffset = Math.max(maxAnchorOffset, anchorOffset);
		}
	}

	/**
	 * Picks the window of a signature that is least likely to turn up in unrelated
	 * data: the earliest one with the most distinct byte values.
	 *
	 * @return the offset of the window within the signature
	 */
	static int chooseAnchor(byte[] bytes) {
		int best = 0;
		int bestDistinct = 0;
		for (int offset = 0; offset + ANCHOR_LENGTH <= bytes.length &&
			bestDistinct < ANCHOR_LENGTH; offset++) {
			int distinct = distinctBytesAt(bytes, offset);
			if (distinct > bestDistinct) {
				best = offset;
				bestDistinct = distinct;
			}
		}
		return best;
	}

	/** @return how many different values the window at the offset holds */
	private static int distinctBytesAt(byte[] bytes, int offset) {
		int distinct = 0;
		for (int i = 0; i < ANCHOR_LENGTH; i++) {
			boolean seenBefore = false;
			for (int j = 0; j < i; j++) {
				seenBefore |= bytes[offset + j] == bytes[offset + i];
			}
			if (!seenBefore) {
				distinct++;
			}
		}
		return distinct;
	}

	/** @return the length of the longest signature, or 0 if there are none */
	int getMaxLength() {
		return maxLength;
	}

	/** @return true if there is nothing to search for */
	boolean isEmpty() {
		return byAnchor.isEmpty();
	}

	/**
	 * Reports every signature that starts at an offset below {@code startLimit} and
	 * lies completely within the first {@code length} bytes of {@code data}.
	 * <p>
	 * The two limits let a caller search a long stream in pieces: it reads each
	 * piece with some extra bytes at the end, and passes the size of the piece as
	 * {@code startLimit} so that a match is reported by exactly one piece.
	 * <p>
	 * Matches are reported in order of offset. Signatures matching at the same
	 * offset are reported in the order they were given to the constructor.
	 */
	void match(byte[] data, int length, int startLimit, Listener listener) {
		// A signature that starts below startLimit has its anchor at most
		// maxAnchorOffset bytes further on.
		int end = (int) Math.min((long) length - ANCHOR_LENGTH + 1,
			(long) startLimit + maxAnchorOffset);

		// The window holds the bytes at position .. position + 3. Each step shifts
		// one byte in, so start with the first three.
		int window = 0;
		for (int i = 0; i < ANCHOR_LENGTH - 1 && i < length; i++) {
			window = (window << 8) | (data[i] & 0xFF);
		}

		// Anchors are met in a different order than the signatures start in
		List<Match> matches = null;
		for (int position = 0; position < end; position++) {
			window = (window << 8) | (data[position + ANCHOR_LENGTH - 1] & 0xFF);
			if (!slotHasAnchor[slotOf(window)]) {
				continue;
			}
			List<Anchored> candidates = byAnchor.get(window);
			if (candidates == null) {
				continue;
			}
			for (Anchored candidate : candidates) {
				int start = position - candidate.anchorOffset();
				byte[] bytes = candidate.signature().getBytes();
				if (start >= 0 && start < startLimit && bytes.length <= length - start &&
					Arrays.equals(data, start, start + bytes.length, bytes, 0, bytes.length)) {
					if (matches == null) {
						matches = new ArrayList<>();
					}
					matches.add(new Match(start, candidate));
				}
			}
		}

		if (matches != null) {
			matches.sort(BY_OFFSET_THEN_ORDER);
			for (Match match : matches) {
				listener.matched(match.anchored().signature(), match.offset());
			}
		}
	}

	/** @return the four bytes at the offset as one number */
	private static int windowAt(byte[] data, int offset) {
		return ((data[offset] & 0xFF) << 24) | ((data[offset + 1] & 0xFF) << 16) |
			((data[offset + 2] & 0xFF) << 8) | (data[offset + 3] & 0xFF);
	}

	/**
	 * Spreads windows over the slots using all four of their bytes, so that a
	 * window sharing only some bytes with an anchor rarely shares its slot.
	 */
	private static int slotOf(int window) {
		return (window * 0x9E3779B1) >>> (Integer.SIZE - SLOT_BITS);
	}
}
