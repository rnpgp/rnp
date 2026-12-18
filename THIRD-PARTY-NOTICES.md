Licenses & Copyright
====================

This license file adheres to the formatting guidelines of
[readable-licenses](https://github.com/nevir/readable-licenses).


MIT License for SHA-1 collision detection code
----------------------------------------------

These files are derived from
[sha1collisiondetection-tools](https://github.com/cr-marcstevens/sha1collisiondetection-tools),
which is distributed with this [license](https://github.com/git/sha1collisiondetection/blob/master/LICENSE.txt)
reproduced below.

* `src/lib/crypto/sha1cd/sha1.{c,h}`
* `src/lib/crypto/sha1cd/ubc_check.{c,h}`

Copyright (c) 2017:

    Marc Stevens
    Cryptology Group
    Centrum Wiskunde & Informatica
    P.O. Box 94079, 1090 GB Amsterdam, Netherlands
    marc@marc-stevens.nl

    Dan Shumow
    Microsoft Research
    danshu@microsoft.com

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.


Wycheproof test vectors
-----------------------

`src/tests/cipher.cpp` embeds known-answer verification vectors from the
[Wycheproof project](https://github.com/C2SP/wycheproof) (testvectors_v1),
which is licensed under the Apache License, Version 2.0. You may obtain a copy
of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
License for the specific language governing permissions and limitations under
the License.
