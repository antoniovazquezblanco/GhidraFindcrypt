package findcrypt;

import ghidra.program.model.address.Address;

/**
 * One place in a program where a signature was found.
 *
 * @param address   the address of the first byte
 * @param signature the signature found there
 */
record Finding(Address address, CryptSignature signature) {

	/** @return the number of bytes the finding covers */
	int length() {
		return signature.getBytes().length;
	}

	/** @return the address of the last byte */
	Address lastAddress() {
		return address.add(length() - 1);
	}
}
