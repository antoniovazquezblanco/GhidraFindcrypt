package findcrypt;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.address.GenericAddressSpace;

class FindingFilterTest {

	private static final AddressSpace RAM =
		new GenericAddressSpace("ram", 32, AddressSpace.TYPE_RAM, 0);
	private static final AddressSpace OTHER =
		new GenericAddressSpace("other", 32, AddressSpace.TYPE_RAM, 1);

	/** Creates a finding covering {@code length} bytes from {@code offset}. */
	private static Finding finding(AddressSpace space, String name, long offset, int length) {
		CryptSignature signature = new CryptSignature(name, "AB".repeat(length));
		return new Finding(space.getAddress(offset), signature);
	}

	private static Finding finding(String name, long offset, int length) {
		return finding(RAM, name, offset, length);
	}

	private static List<String> kept(Finding... findings) {
		List<String> names = new ArrayList<>();
		for (Finding finding : FindingFilter.dropContained(List.of(findings))) {
			names.add(finding.signature().getName());
		}
		return names;
	}

	@Test
	void dropsFindingAtTheStartOfALongerOne() {
		assertEquals(List.of("SHA_1"),
			kept(finding("MD4", 0x100, 16), finding("SHA_1", 0x100, 20)));
	}

	@Test
	void dropsFindingInTheMiddleOfALongerOne() {
		assertEquals(List.of("OUTER"),
			kept(finding("OUTER", 0x100, 64), finding("INNER", 0x110, 8)));
	}

	@Test
	void dropsFindingAtTheEndOfALongerOne() {
		assertEquals(List.of("OUTER"),
			kept(finding("OUTER", 0x100, 64), finding("INNER", 0x138, 8)));
	}

	@Test
	void dropsFindingsNestedSeveralLevelsDeep() {
		assertEquals(List.of("OUTER"), kept(finding("INNERMOST", 0x114, 4),
			finding("INNER", 0x110, 16), finding("OUTER", 0x100, 64)));
	}

	@Test
	void keepsFindingsThatCoverExactlyTheSameBytes() {
		assertEquals(List.of("SHA256_K", "SHACAL2_K"),
			kept(finding("SHA256_K", 0x100, 256), finding("SHACAL2_K", 0x100, 256)));
	}

	@Test
	void keepsFindingsThatOnlyPartlyOverlap() {
		assertEquals(List.of("FIRST", "SECOND"),
			kept(finding("FIRST", 0x100, 16), finding("SECOND", 0x108, 16)));
	}

	@Test
	void keepsFindingsThatTouchWithoutOverlapping() {
		assertEquals(List.of("FIRST", "SECOND"),
			kept(finding("FIRST", 0x100, 16), finding("SECOND", 0x110, 16)));
	}

	@Test
	void dropsFindingInsideAnEarlierFindingThatReachesFurther() {
		// LATE starts after LONG and ends before it, with SHORT in between
		assertEquals(List.of("LONG", "SHORT"), kept(finding("LONG", 0x100, 64),
			finding("SHORT", 0x200, 8), finding("LATE", 0x120, 8)));
	}

	@Test
	void doesNotCompareFindingsInDifferentAddressSpaces() {
		assertEquals(List.of("OUTER", "ELSEWHERE"), kept(finding(RAM, "OUTER", 0x100, 64),
			finding(OTHER, "ELSEWHERE", 0x110, 8)));
	}

	@Test
	void returnsFindingsInAddressOrder() {
		assertEquals(List.of("LOW", "MIDDLE", "HIGH"), kept(finding("HIGH", 0x300, 8),
			finding("LOW", 0x100, 8), finding("MIDDLE", 0x200, 8)));
	}
}
