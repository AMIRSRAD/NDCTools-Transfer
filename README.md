# NDCTools downloads

Packages of NDCTools, on the [Releases](../../releases) page. Every zip is protected with a password
(AES-256). There is no public download; the password is given only to the people the packages are
for.

To see what NDCTools is, visit the [showcase](https://github.com/AMIRSRAD/NDCTools-ShowCase).

## Opening a package

- With 7-Zip or WinRAR: open the zip and enter the password. The ordinary zip is inside.
- Without them: save `open-zip.ps1` from this repository next to the zip and run

  ```
  powershell -ExecutionPolicy Bypass -File open-zip.ps1 NAME-OF-THE.zip
  ```

  It asks for the password and writes the ordinary zip next to it.

Windows Explorer cannot open these zips by itself.
