## Development

### Development environment

1. First, install [Eclipse for Java Developers](https://www.eclipse.org/downloads/packages/).
2. Once installed, open Eclipse and click on `Help` > `Install New Software...`. A window will pop up.
3. Click on `Add...` > `Archive...`. It will open a file selection dialog. In this dialog, please select `GhidraDev.zip` file from `<Your Ghidra install dir>/Extensions/Eclipse/GhidraDev/`.
4. Check Ghidra category (or GhidraDev entry).
5. Repeatedly click `Next`.
6. Accept the terms of the license agreement.
7. Check the `Unsigned` table entry and click `Trust Selected`.
8. Restart Eclipse...

### Importing the project

After all of that, if you still want to develop and/or contribute to the project, first clone this repository:
```bash
git clone git@github.com:antoniovazquezblanco/GhidraFindcrypt.git
```

In Eclipse:
1. Click on `File` > `Import...`.
2. In the dialog click on `General` > `Projects from Folder or Archive` > `Next`.
3. Click on `Directory...` and select the `GhidraFindcrypt` folder you have just cloned.
4. Click on `Finish`.
5. Right click on the just imported project `GhidraDev` > `Link Ghidra...`.
6. Select your desired Ghidra installation and click on `Finish`.

You are now ready to develop!

### Building and testing from the command line

Eclipse is not needed to build or to test. Point `GHIDRA_INSTALL_DIR` to a Ghidra installation and use the Gradle wrapper:

```bash
export GHIDRA_INSTALL_DIR=<absolute path to your Ghidra installation>
./gradlew test               # Run the tests
./gradlew buildExtension     # Build the extension zip into dist/
./gradlew installExtension   # Build the extension and install it into that Ghidra
./gradlew uninstallExtension # Remove it again
./gradlew runInGhidra        # Install the extension and launch Ghidra
```

The tests run against the Ghidra installation you point to. They create small programs in memory, so no sample binaries are needed.

### Adding a constant

The constants the analysis searches for are listed in `data/database.json`. No Java is needed to add one. Each entry looks like this:

```json
{
  "name":"SHA_1",
  "wordLength":4,
  "hexBytes":"0123456789ABCDEFFEDCBA9876543210F0E1D2C3"
}
```

| Key          | Required | Description                                                                                                       |
| :----------- | :------- | :---------------------------------------------------------------------------------------------------------------- |
| `name`       | Yes      | Name of the constant, using letters, digits and underscores. Its label will be `CRYPT_` followed by this name.     |
| `hexBytes`   | Yes      | The constant in hexadecimal, as a little-endian machine stores it. At least 4 bytes.                               |
| `wordLength` | No       | Size in bytes of the words the constant is made of: `2`, `4` or `8`. Leave it out for a constant made of bytes, such as an S-box. |

A constant with a `wordLength` is searched for in both byte orders, so list it once, in little-endian order. In the example above the first word of SHA-1, `0x67452301`, is written `01234567`.

After adding or changing an entry, run the tests. They check the database file itself: that every entry is well formed, that names are unique and that no two entries have the same bytes. If two algorithms really do share a constant, add the pair to `KNOWN_IDENTICAL` in `DatabaseFileTest`.
