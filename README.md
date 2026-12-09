# Ghidra FindCrypt

[![Build](https://github.com/antoniovazquezblanco/GhidraFindcrypt/actions/workflows/main.yml/badge.svg)](https://github.com/antoniovazquezblanco/GhidraFindcrypt/actions/workflows/main.yml)
[![CodeQL](https://github.com/antoniovazquezblanco/GhidraFindcrypt/actions/workflows/codeql.yml/badge.svg)](https://github.com/antoniovazquezblanco/GhidraFindcrypt/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/antoniovazquezblanco/GhidraFindcrypt/badge)](https://scorecard.dev/viewer/?uri=github.com/antoniovazquezblanco/GhidraFindcrypt)

<p align="center">
  <img width="400" src="doc/logo.png" alt="Bug eyed Ghidra looks at complex algorithms">
</p>

Locate the constants of common cryptographic algorithms in your Ghidra programs. This is a fork of another [Ghidra FindCrypt](https://github.com/TorgoTorgo/ghidra-findcrypt) that is a re-write of another [Ghidra FindCrypt](https://github.com/d3v1l401/FindCrypt-Ghidra/) script as an auto analysis module. It also takes better advantage of the Ghidra API to label found constants.

## Installing

This extension is available for installation via the [Ghidra Extension Manager](https://github.com/antoniovazquezblanco/GhidraExtensionManager).

You may also install this extension by going to the [releases page](https://github.com/antoniovazquezblanco/GhidraFindcrypt/releases) and downloading the latest version for your Ghidra distribution. In order to install from the release, in Ghidra main window go to `File` > `Install extensions...`. In the new window press the `+` icon to import the downloaded zip.

## Usage

Once the extension is installed, a new analysis called "Find Crypt" is added to the Auto Analyze window. It is enabled by default and it is safe to re-run.

If you have an existing file, open the `Analysis` menu in the CodeBrowser tool and click `Auto Analyze`. Select the "Find Crypt" analysis from the list and click `Analyze`. To search only a part of a program, select it and run "Find Crypt" from `Analysis` > `One Shot`.

For every constant found, the analysis:

- Adds a label with the name of the constant, prefixed with `CRYPT_` to group them together. You can find these labels in the "Labels" folder in the Symbol Tree window.
- Adds a bookmark in the "Crypto Constant" category with the name and the size of the constant. Open `Window` > `Bookmarks` to list them all and jump to each one.
- Sets the datatype of the constant to an array. If a datatype has already been applied by another analysis module, that other module takes precedence.

Constants made of 16, 32 or 64 bit words are searched for in both byte orders, whatever the byte order of the processor. The bookmark tells you which one was found. A constant found in the byte order of the program gets an array of words as datatype, any other gets an array of bytes.

Two cases are handled differently:

- A constant found inside an instruction, usually as an immediate operand, only gets a bookmark on that instruction. No label or datatype is placed in the middle of code.
- A constant that lies entirely inside a longer one is not reported, only the longer one is. The MD4 initial state, for example, is the start of the SHA-1 initial state.

### Options

The analysis has the following options in the Analysis Options window:

| Option                    | Default | Description                                                                                                                                    |
| :------------------------ | :------ | :--------------------------------------------------------------------------------------------------------------------------------------------- |
| Create Analysis Bookmarks | On      | Add a bookmark for every constant found.                                                                                                        |
| Apply Data Types          | On      | Set the datatype of every constant found.                                                                                                       |
| Minimum Constant Length   | 4       | Ignore constants shorter than this many bytes. Raise it to leave out short constants such as the TEA delta, which also shows up in unrelated code. |

## Development

For development instructions checkout [doc/Develop.md](doc/Develop.md).
