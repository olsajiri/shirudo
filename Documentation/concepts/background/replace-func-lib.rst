..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Explanation
:audience: All readers

Replacing functions and libraries in a process
==============================================

A bug in a shared library stays in every process that mapped it until
the fixed package is installed and each of those processes restarts. A
upatch can ship a shared library of its own and a uprobe that sends
processes into it, without a change to a file of the distribution. It
does so in one of two ways:

- function replacement: calls of a function, in a program or a
  library, run a function of the shipped library;
- library replacement: the dynamic linker loads the shipped library
  wherever a process asks for a library by its ``DT_SONAME``.

Both work on x86-64 with glibc. This page explains what each build
takes, what the builder puts into the upatch, and what the BPF program
does in the process.

What the two share
------------------

Each is a BPF upatch with one extra input, a shared library, given to
``shirudo build`` with ``--replace-func`` or ``--replace-lib``. The
builder puts the library into the signed ``SLIB`` section and writes
what the program needs to know about it into the program's ``.rodata``,
which the signature covers too. The source of the program never names a
path or an address of the library.

.. code-block:: text

   operator                                  target

   prog.bpf.c ---+                           shirudo upatch load
                 |                             1. verify the signature
   library.so ---+--> shirudo build            2. check the build IDs
                 |      compile prog.bpf.c     3. write SLIB, sealed, to
   target's   ---+      fill .rodata              /run/shirudo-so/<upatch>.so
   binaries             SLIB = library.so      4. load the programs
                        sign                   5. attach the uprobes
                          |
                          v                  process hits a uprobe
                     <upatch>.upatch ------>   the program changes its
                                               registers and memory

The target installs the library as ``/run/shirudo-so/<upatch>.so``
before a uprobe attaches, so no process is sent to a file that is not
there. The file carries the seal: root cannot write, rename or remove
it while the upatch is loaded. The unload removes it.

The programs are ``uprobe.multi.s``, sleepable uprobes, because they
call ``bpf_user_anon_mmap()``, ``bpf_user_munmap()``,
``bpf_copy_to_user()`` and ``bpf_copy_from_user()``, kfuncs that map
pages in the process and read and write its memory, and that may sleep.
Function replacement maps one of its pages executable and writes its
trampoline there. The kernel lets only a signed loader load a program
that calls these kfuncs (T16 in :doc:`/security/threat-model`).

A uprobe is placed at a file offset, which is right for one build of a
binary. The builder reads the binaries of the target, records the GNU
build ID of each in the upatch, and the target refuses the load with
``binary_mismatch`` when its file has another build ID. The builder
takes the binaries from ``--sysroot``, a copy of the target's root, or
from ``--uprobe-file``, as :doc:`/reference/cli/build` describes.

Function replacement
--------------------

Input
~~~~~

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Input
     - What it has to be
   * - Replacement library
     - A shared object that defines the replacement as a function with
       the arguments and the return type of the original. Its name is
       free: ``--replace-func`` names it. It has no ``main()`` and
       needs no ``DT_SONAME``.
   * - BPF source
     - One ``uprobe.multi.s`` program whose section names the binary
       and the function to replace, and whose body is
       ``return func_replace(ctx, <function>);`` from
       :src:`upatches/func-replace/func_replace.h`, with a
       ``REPLACE_FUNC(<function>);`` that declares the function of the
       library.
   * - Binary that holds the original
     - The target's build, for the offset of the function and the build
       ID.
   * - libc
     - The target's build, by its path on the target, for the address
       of ``dlopen()`` and the build ID.

The source is short, because the header does the work:

.. code-block:: c

   #include "func_replace.h"

   char _license[] SEC("license") = "Dual BSD/GPL";

   REPLACE_FUNC(OpenSSL_version);

   SEC("uprobe.multi.s//usr/lib/x86_64-linux-gnu/libcrypto.so.3:OpenSSL_version")
   int replace_openssl_version(struct pt_regs *ctx)
   {
   	return func_replace(ctx, OpenSSL_version);
   }

The section names the function to replace, ``REPLACE_FUNC()`` and
``func_replace()`` the function of the library that takes its place.
Here the two have one name, and they may differ.

The library holds the replacement, here in ``version.c``. It takes the
argument of the original and returns the same type:

.. code-block:: c

   const char *OpenSSL_version(int type)
   {
   	return "replaced OpenSSL_version";
   }

It does not call the original: the call would hit the uprobe again and
come back to the replacement.

The build compiles the library and names it, the function in it and the
target's libc:

.. code-block:: console

   operator$ cc -O2 -fPIC -shared -o version.so version.c
   operator$ shirudo build replace.bpf.c --name openssl-version --keys-dir ~/shirudo-keys --vmlinux <vmlinux-h> --extra-cflags "-Iupatches/func-replace" --sysroot <root> --replace-func version.so:OpenSSL_version:/usr/lib/x86_64-linux-gnu/libc.so.6

Several functions
~~~~~~~~~~~~~~~~~

A upatch replaces several functions with functions of its one library.
The source has one program and one ``REPLACE_FUNC()`` for each, and the
programs may probe different binaries:

.. code-block:: c

   #include "func_replace.h"

   char _license[] SEC("license") = "Dual BSD/GPL";

   REPLACE_FUNC(fooFunc);
   REPLACE_FUNC(barFunc);

   SEC("uprobe.multi.s//usr/bin/app:fooFunc")
   int replace_foo(struct pt_regs *ctx)
   {
   	return func_replace(ctx, fooFunc);
   }

   SEC("uprobe.multi.s//usr/lib/x86_64-linux-gnu/libapp.so.1:barFunc")
   int replace_bar(struct pt_regs *ctx)
   {
   	return func_replace(ctx, barFunc);
   }

The build takes one ``--replace-func`` for each function, all with the
same library and the same libc:

.. code-block:: console

   operator$ shirudo build replace.bpf.c --name app-fix --keys-dir ~/shirudo-keys --vmlinux <vmlinux-h> --extra-cflags "-Iupatches/func-replace" --sysroot <root> --replace-func fix.so:fooFunc:/usr/lib/x86_64-linux-gnu/libc.so.6 --replace-func fix.so:barFunc:/usr/lib/x86_64-linux-gnu/libc.so.6

The builder matches the options and the declarations by the name of the
function. It fails the build for an option without a ``REPLACE_FUNC()``
and for a ``REPLACE_FUNC()`` without an option. Each function has its
own trampoline in a thread, set up on the thread's first call of it.

What the builder writes
~~~~~~~~~~~~~~~~~~~~~~~

The builder writes to two places: the read-only data of the BPF
program and the sections of the ``.upatch`` file.

The read-only data is the ``.rodata`` of the compiled program, its
``const volatile`` global variables. The builder fills them after it
compiles the source and before it signs, so the signature covers the
values and the program reads them as constants:

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - ``.rodata`` variable
     - Value
   * - ``replace_so_path``
     - ``/run/shirudo-so/<upatch>.so``, the path the target installs
       the library at.
   * - ``replace_sym_off__<function>``
     - The address of ``<function>`` in the library, counted from where
       the library loads. One for each ``--replace-func``.
   * - ``replace_libc_name``
     - The file name of the libc, ``libc.so.6``.
   * - ``replace_dlopen_off``
     - The address of ``dlopen()`` in the libc, counted from where libc
       loads.
   * - ``replace_stub``
     - The trampoline's bytes, the assembled
       :src:`tools/shirudo-build/stub.S`, the same for every upatch.
   * - ``replace_stub_dataptr_off``
     - Where in the trampoline the program patches the data page's
       address.

The program has to define these variables, with these names and
sizes: the builder sets them by name and fails the build when one is
missing or has another size. ``func_replace.h`` defines all but the
per-function offset, which ``REPLACE_FUNC()`` defines, so a source that
includes the header needs no definition of its own.

The addresses are fixed by the builds of the library and of libc.
Where each of them loads differs per process, so the program adds the
load address at run time.

The sections belong to the ``.upatch`` file, beside the program, and
the target reads them before it loads the program:

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Section of the upatch
     - Content
   * - ``SLIB``
     - The library, byte for byte. The target writes it to
       ``/run/shirudo-so/<upatch>.so``.
   * - ``UPBI``
     - The path of the libc on the target and its build ID. The target
       compares them with its file before it loads the program.
   * - ``UPGM``
     - The offset of each original function and the build ID of its
       binary, as for every uprobe.

What the program does
~~~~~~~~~~~~~~~~~~~~~

The kernel runs the program each time a thread reaches the first
instruction of the original function. The program sees the registers of
the thread and may change them, and the thread continues at the
instruction pointer the program leaves.

The replacement is in a library the process has not mapped, and no BPF
program can map a library or call ``dlopen()``. So on a thread's first
call of the function the program writes a small trampoline into the
process and sends the thread there; the trampoline calls the process's
own ``dlopen()``, resolves the replacement and jumps to it, all in one
hit. The trampoline is the assembled bytes of
:src:`tools/shirudo-build/stub.S`; the builder bakes them into
``replace_stub``, and the program patches one field in the copy it
writes.

The program keeps a stage per thread in task storage. On the first call
it reads the three bytes after the probe to confirm the function begins
with ``endbr64`` (the probe's breakpoint sits on the first byte), finds
libc in the mappings for ``dlopen()``'s address, maps a read-write data
page and a read-execute code page with ``bpf_user_anon_mmap()``, fills
the data page with the library's path, ``dlopen()``'s address, the
replacement's offset and the function's entry, writes the trampoline to
the code page with ``bpf_copy_to_user()`` (which writes through the
read-only mapping), and points the thread at the code page. It patches
only the data page's address into the trampoline's ``movabs``;
everything else in the trampoline is position-independent.

.. code-block:: text

   thread                      program / trampoline

   caller: call f(a, b)
        |
        v
   entry of f()  ---------->   program, first call on the thread
                                 write the data page and the trampoline
                                 ip = trampoline
        |
        v
   trampoline                  data page state: none
     dlopen(path, RTLD_NOW)      the dynamic linker maps the library
     resolved = handle->l_addr + replace_sym_off__<function>
     state = resolved
     jmp replacement            (a, b) and the return address untouched
        |
        v
   replacement(a, b)
        |  ret
        v
   caller, after the call

   every later call on the thread:

   entry of f()  ---------->   program, stage active
                                 ip = trampoline
        |
        v
   trampoline                  data page state: resolved
     jmp resolved
        |
        v
   replacement(a, b)

The handle ``dlopen()`` returns is glibc's ``struct link_map``, whose
first member is the address the library loaded at; the trampoline adds
the replacement's offset to it. The data page holds a state word that
the trampoline sets to resolving before it calls ``dlopen()`` and to
resolved once it has the address, and reads first on every later call.
The program finds libc by walking the mappings for a file named as
``replace_libc_name`` says and takes the start of the lowest one.

To run the original the trampoline cannot jump to it directly: a direct
jump reaches only within two gigabytes, and the kernel maps the code
page far from the executable. So it jumps, through the data page, to the
function's own entry, the one address with an ``endbr64`` an indirect
jump may land on. That re-fires the uprobe, and the program, finding its
stage active, reads the state the trampoline left and runs the original
instruction out of line rather than send the thread to the code page
again.

Cases beside the main path:

- A call made while ``dlopen()`` runs, from a constructor of the
  library, reaches the trampoline with the state at resolving, and the
  program runs the original, so the thread does not enter ``dlopen()``
  again.
- ``dlopen()`` that returns NULL sets the state to failed, and the
  program runs the original for that call and every later one.
- A function whose entry is not ``endbr64``, a process without the
  named libc, or a failed mapping or write leaves the function as it
  is: the program points the thread nowhere and the kernel runs the
  original instruction, for this call and every later one on the
  thread. The ``replace_errors`` map counts each reason, and ``upatch
  get`` shows it.
- After an ``exec`` the thread's pages are gone with the old address
  space. The program compares ``self_exec_id`` of the task with the one
  it saved and sets up again.

Each thread has its own pages and loads the library itself; a function
the upatch also replaces maps its own pages on its own first call. The
linker returns the library it has already mapped, so the extra
``dlopen()`` only takes a reference.

Limits
~~~~~~

The trampoline enters the replacement with every register and the stack
as the caller left them, so a function with any kind of argument
reaches its replacement unchanged. It requires the function to begin
with ``endbr64``, the landing pad ``-fcf-protection=full`` emits, and
leaves a function built without it alone. A process that maps another
file named like the libc, as a process in a container does, takes
``dlopen()`` from an address meant for another build. The code and data
pages and the library stay mapped in a process after the unload. R31 in
:doc:`/security/threat-model` lists these.

Library replacement
-------------------

Input
~~~~~

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Input
     - What it has to be
   * - Replacement library
     - A complete library that takes the place of the original: the
       same ``DT_SONAME``, shorter than 64 bytes, and every symbol and
       symbol version that programs of the target require of the
       original. The builder checks only that it has a ``DT_SONAME``.
   * - BPF source
     - Two ``uprobe.multi.s`` programs on the target's dynamic linker,
       one at ``_dl_map_new_object`` that returns ``lib_replace(ctx)``
       and one at ``_dl_new_object`` that returns
       ``lib_replace_name(ctx)``, both from
       :src:`upatches/lib-replace/lib_replace.h`.
       :src:`upatches/lib-replace/lib-replace.bpf.c` is that source for
       Ubuntu on x86-64.
   * - Dynamic linker
     - The target's build of ``ld.so`` and its separate debug file. The
       two functions are internal, and a distribution ships ``ld.so``
       without symbols for them, so the builder reads their addresses
       from the debug file, which it looks for in the ``--sysroot`` or
       on the host, never through ``--uprobe-file``.

The source holds the two programs and nothing else:

.. code-block:: c

   #include "lib_replace.h"

   char _license[] SEC("license") = "Dual BSD/GPL";

   SEC("uprobe.multi.s//usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2:_dl_map_new_object")
   int replace_lib(struct pt_regs *ctx)
   {
   	return lib_replace(ctx);
   }

   SEC("uprobe.multi.s//usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2:_dl_new_object")
   int replace_lib_name(struct pt_regs *ctx)
   {
   	return lib_replace_name(ctx);
   }

It names neither the library nor its ``DT_SONAME``, so one
source serves every library on targets with that linker path. The build
needs no libc, because the program calls nothing in the process:

.. code-block:: console

   operator$ shirudo build upatches/lib-replace/lib-replace.bpf.c --name zlib-fix --keys-dir ~/shirudo-keys --vmlinux <vmlinux-h> --sysroot <root> --replace-lib libz-fixed.so

What the builder writes
~~~~~~~~~~~~~~~~~~~~~~~

As for function replacement, the builder fills ``.rodata`` variables
of the program before it signs:

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - ``.rodata`` variable
     - Value
   * - ``replace_lib_soname``
     - The ``DT_SONAME`` the builder read from the library, such as
       ``libz.so.1``.
   * - ``replace_lib_path``
     - ``/run/shirudo-so/<upatch>.so``.

The program has to define both, and ``lib_replace.h`` does, so a source
that includes the header has them.

The builder also writes these sections of the ``.upatch`` file:

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Section of the upatch
     - Content
   * - ``SLIB``
     - The library, byte for byte.
   * - ``UPGM``
     - The offsets of the two functions in ``ld.so`` and its build ID.

There is no ``UPBI`` section. The build ID of ``ld.so`` in ``UPGM``
ties the upatch to one build of glibc.

What the program does
~~~~~~~~~~~~~~~~~~~~~

The dynamic linker calls ``_dl_map_new_object(loader, name, ...)`` for
every library it is asked for: a ``DT_NEEDED`` entry of a program or of
another library, a ``dlopen()``, an ``LD_PRELOAD``. The call comes
before the linker searches its paths, and ``name`` is still what the
process asked for. A name with a slash in it is a path that the linker
opens as it is. The first program therefore swaps the name for the
path of the shipped library:

.. code-block:: text

   a process asks for "libz.so.1"

   _dl_map_new_object(loader, name = "libz.so.1", ...)
     |
     +-> program 1         read the string rsi points at
     |                     last component == replace_lib_soname?
     |                       no:  leave the call alone
     |                       yes: write replace_lib_path to the page
     |                            of the process, remember rsi
     |                            rsi = page
     v
   the linker opens "/run/shirudo-so/<upatch>.so"
     |
     v
   _dl_new_object(realname, libname = page, ...)
     |
     +-> program 2         rsi == page and a name is remembered?
     |                       yes: rsi = the remembered name
     v
   the linker records the library:
     file  /run/shirudo-so/<upatch>.so
     name  "libz.so.1"

The path has to be in the memory of the process for the linker to read
it. The program maps one read-only page per process the first time it
needs one, and writes the path to it on every use, which
``bpf_copy_to_user()`` can do through a read-only mapping. The linker
copies the name before ``_dl_map_new_object()`` returns, so the next
load takes the same page.

The second program exists for the check of symbol versions. A program
that requires versions of a library, as most programs do of the
libraries of a distribution, names the library in its ``DT_VERNEED``.
The linker looks that name up among the names it recorded for the
libraries it loaded. With the first program alone, the library is
recorded under its path, the lookup of ``libz.so.1`` finds nothing and
the linker aborts the process. ``_dl_new_object()`` is where the linker
records the name, in ``rsi`` again, so the second program puts the name
the process asked for back there.

The state is one entry per process, kept at the thread group leader:
the address of the page, the name to put back and ``self_exec_id``, by
which the program notices an ``exec``. Two threads do not use the page
at once: the linker holds its load lock around these calls, or runs
them on the only thread before ``main()``. The
``replace_counts`` map counts the loads that got the library and the
ones that failed, and ``upatch get`` shows it.

Limits
~~~~~~

The uprobes see loads that start after they attach. A process that
mapped the original keeps it until it restarts, and so does a static
binary, and a process whose dynamic linker is another file, as in a
container image. Every new process that asks for the ``DT_SONAME`` gets
the shipped library, so a library that lacks a symbol or a version
breaks each of them at start. The library stays mapped in a process
after the unload. R32 in :doc:`/security/threat-model` lists these.

Which one to use
----------------

.. list-table::
   :header-rows: 1
   :widths: 24 38 38

   * - Question
     - Function replacement
     - Library replacement
   * - What is shipped
     - A function, or several, in one small library
     - A whole build of the library
   * - Where the uprobe is
     - The function to replace
     - Two functions of ``ld.so``
   * - Which processes
     - Every thread that calls the function, running processes too
     - Processes that load the library after the load of the upatch
   * - Cost
     - A uprobe hit on every call of the function
     - One or two uprobe hits on every library a process loads
   * - Tied to
     - The builds of the probed binary and of libc
     - The build of ``ld.so``

Related
-------

- :doc:`/upatches/write/attach-kinds` for the sections ``shirudo build``
  accepts and the limits of a uprobe section
- :doc:`/reference/cli/build` for ``--replace-func``, ``--replace-lib``,
  ``--sysroot`` and ``--uprobe-file``
- :doc:`/reference/formats/upatch-format` for the ``SLIB`` and ``UPBI``
  sections
- :doc:`/security/threat-model` for T16, R31 and R32
