package findcrypt;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

import ghidra.program.model.address.Address;

/**
 * Decides which findings are worth reporting.
 */
final class FindingFilter {

	private FindingFilter() {
	}

	/**
	 * Removes every finding whose bytes lie entirely inside a longer finding.
	 * <p>
	 * Some constants are a piece of a bigger one: the MD4 initial state is the
	 * first 16 bytes of the SHA-1 initial state, for example. Wherever the bigger
	 * constant is found the smaller one matches too, and reporting it only adds
	 * noise.
	 * <p>
	 * Findings that cover exactly the same bytes are all kept, as neither is the
	 * more specific one.
	 *
	 * @return the remaining findings, ordered by address
	 */
	static List<Finding> dropContained(List<Finding> findings) {
		// Order by start address, longest first, so that anything that could contain
		// a finding comes before it.
		List<Finding> sorted = new ArrayList<>(findings);
		sorted.sort(Comparator.comparing(Finding::address)
				.thenComparing(Comparator.comparingInt(Finding::length).reversed()));

		List<Finding> kept = new ArrayList<>();
		// The kept finding that reaches the highest address so far. Every finding
		// still to come starts at or after its start, so a finding lies inside it
		// exactly when it ends at or before its end.
		Finding cover = null;
		for (Finding finding : sorted) {
			if (cover != null && !sameSpace(cover.address(), finding.address())) {
				cover = null;
			}
			boolean inside = cover != null &&
				finding.lastAddress().compareTo(cover.lastAddress()) <= 0;
			if (inside && cover.length() > finding.length()) {
				continue;
			}
			kept.add(finding);
			if (!inside) {
				cover = finding;
			}
		}
		return kept;
	}

	private static boolean sameSpace(Address a, Address b) {
		return a.getAddressSpace().equals(b.getAddressSpace());
	}
}
