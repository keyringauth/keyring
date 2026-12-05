# Common Passwords

`common.txt` is a copy of the PHP package's [`resources/passwords/common.txt`](../../../../resources/passwords/README.md), the list `PasswordRules` refuses new passwords from: 13,052 entries, trimmed and lowercased, one per line. It's kept here so the module builds on its own. `TestTheCommonPasswordsAreThePHPPackagesOwn` in `passwords_internal_test.go` pins the count, and the PHP package's `tests/Unit/PortsTest.php` fails when the copy and its file differ, so rebuild the PHP package's list as its README says and copy it here. That README has the source, [SecLists](https://github.com/danielmiessler/SecLists) at tag `2026.2`, and how the list is built.

## Licence

SecLists is MIT licensed:

> MIT License
>
> Copyright (c) 2018 Daniel Miessler
>
> Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:
>
> The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.
>
> THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
