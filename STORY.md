# Case File 8: coreburnd, everything and still not enough

The eighth unit is the last one on the decommission list, and
somebody at Fenwick clearly wanted it to be the hard one: NX,
canary, PIE, FORTIFY, full RELRO, all compiled in at once, every
protection the vendor's toolchain knows how to enable. Dax Oyelaran
reads the build flags twice before touching the binary, half-
expecting this to finally be the unit where the mitigations actually
do their job.

They don't, because they were never aimed at the two things wrong
with this service. The format string in `NOTE` is the same bug from
two units back -- FORTIFY checks that a format string with `%n` in
it isn't sitting in writable memory, and simply has nothing to say
about one with no arguments that just reads. The heap bug in `WRITE`
is the same one from the unit after that -- full RELRO locks a table
neither primitive ever touches. Eight builds, eight different stacks
of protection, and the same two mistakes just keep riding along
underneath each one, untouched, because the people adding
mitigations were solving problems the code didn't actually have.

Dax doesn't need a new technique for this one. Just both of the old
ones, back to back, the leak doing for the write what an honest
command used to do for free. The case file for unit one was about a
buffer with no bounds check. The case file for unit eight is still,
underneath five layers of hardening, about a buffer with no bounds
check -- just now it takes two bugs working together to reach it
instead of one working alone. Fenwick decommissioned all eight
units. None of them earned it the way the paperwork says they did.
