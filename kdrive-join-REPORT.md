# std::filesystem::path::operator/ with hostile components - measured

Lab 192.168.182.151, Ubuntu 24.04, g++ 13.3.0, libstdc++ 20240904. Inert, local files only.

## Refutation condition (stated first - NOT met)
If base / component stayed inside base for every component, the kDrive lead would be dead. It does not.

## 1. Program
Full source on lab: /tmp/labjoin/src/joinprobe.cpp (built with g++ -std=c++17 -O0 -Wall). Core:

```cpp
#include <filesystem>
#include <iostream>
namespace fs = std::filesystem;
static bool within(const fs::path& p, const fs::path& base) {
  auto b = base.begin(), q = p.begin();
  for (; b != base.end(); ++b, ++q) if (q == p.end() || *q != *b) return false;
  return true;
}
int main() {
  const fs::path base = "/Users/u/Library/Caches/kDrive/abc";
  for (std::string c : {"..","../../../etc/x","/tmp/x","a/../../b","..foo","."}) {
    fs::path j = base / c;
    std::cout << c << " | " << j << " | " << j.lexically_normal()
              << " | " << (!within(j.lexically_normal(), base) ? "ESCAPES" : "inside") << "\n";
  }
  /* demo: /tmp/labjoin/base with child a; remove_all(base/"../escaped"); remove_all(deep/"..") */
}
```

Exact program output (verbatim):

```text
base                     = "/Users/u/Library/Caches/kDrive/abc"
base.lexically_normal()  = "/Users/u/Library/Caches/kDrive/abc"
compiler libstdc++       = 20240904

component | base/component | .lexically_normal() | escapes base?
[..] | "/Users/u/Library/Caches/kDrive/abc/.." | "/Users/u/Library/Caches/kDrive/" | YES   (component.is_absolute()=0)
[../../../etc/x] | "/Users/u/Library/Caches/kDrive/abc/../../../etc/x" | "/Users/u/Library/etc/x" | YES   (component.is_absolute()=0)
[/tmp/x] | "/tmp/x" | "/tmp/x" | YES   (component.is_absolute()=1)
[a/../../b] | "/Users/u/Library/Caches/kDrive/abc/a/../../b" | "/Users/u/Library/Caches/kDrive/b" | YES   (component.is_absolute()=0)
[..foo] | "/Users/u/Library/Caches/kDrive/abc/..foo" | "/Users/u/Library/Caches/kDrive/abc/..foo" | no   (component.is_absolute()=0)
[.] | "/Users/u/Library/Caches/kDrive/abc/." | "/Users/u/Library/Caches/kDrive/abc/" | no   (component.is_absolute()=0)

== scratch tree built under "/tmp/labjoin" ==
  exists "/tmp/labjoin/base/a/keep.txt" = 1
  exists "/tmp/labjoin/escaped/victim.txt" = 1

== demo 1: base/"../escaped" ==
  literal                       = "/tmp/labjoin/base/../escaped"
  weakly_canonical              = "/tmp/labjoin/escaped"
  weakly_canonical inside base? = NO - outside base
  exists(sneaky/victim.txt)     = 1
  read via that path            = victim
  remove_all guard (inside /tmp/labjoin, not the root itself) = 1
  remove_all(sneaky) removed 2 entries
  after: escaped exists         = 0
  after: base/a/keep.txt exists = 1

== demo 2: base2/".." (parent) ==
  literal                       = "/tmp/labjoin/demo/base2/.."
  weakly_canonical              = "/tmp/labjoin/demo"
  equals base2 parent           = 1
  remove_all(base2/..) removed 4 entries
  after: demo exists = 1   base2 exists = 0   labjoin still exists = 1

== demo 3: absolute component ==
  base / "/tmp/labjoin/base/a" = "/tmp/labjoin/base/a"
  base string lost entirely    = 1
```

## 2. Table

| component | joined path | escapes base? |
|---|---|---|
| `..` | /Users/u/Library/Caches/kDrive/abc/.. -> /Users/u/Library/Caches/kDrive/ | **YES** |
| `../../../etc/x` | .../abc/../../../etc/x -> /Users/u/Library/etc/x | **YES** |
| `/tmp/x` | /tmp/x (base discarded) | **YES** |
| `a/../../b` | .../abc/a/../../b -> /Users/u/Library/Caches/kDrive/b | **YES** |
| `..foo` | .../abc/..foo | no |
| `.` | .../abc/. -> .../abc/ | no |

## 3. remove_all
No normalisation happens: the literal string reaches opendir/unlinkat and the kernel resolves .. and absolute components. remove_all(base/"..") walks and unlinks base's PARENT; remove_all(base/"/tmp/x") touches only /tmp/x and never base. Containment must be checked with weakly_canonical(), never string prefix.

## 4. Demo (nothing written outside /tmp/labjoin)
Built base/a, base/b, escaped/victim.txt, demo/base2, demo/sib. base/"../escaped" resolves to /tmp/labjoin/escaped, victim.txt was read through it, remove_all deleted 2 entries (escaped gone, base/a intact). demo/base2/".." resolved to /tmp/labjoin/demo; remove_all removed 4 children, and the never-remove-the-scratch-root guard kept /tmp/labjoin alive. Final tree: /tmp/labjoin/base/{a,b} and their files only.

## Verdict
operator/ is pure concatenation - an absolute component discards the base and any .. segment climbs upward - so the kDrive lead is real: every joined path must be weakly_canonicalised and containment-checked before it is read or handed to remove_all.
