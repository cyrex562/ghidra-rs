
/* DWARF func body range[0]: {@address 0x4012c0 004012c0} (129 bytes)
   DWARF func body range[1]: {@address 0x4020e0 004020e0} (41 bytes)
   DWARF: {@address 0x4020e0 guarded} disjoint block 1 */

int guarded(int v)

{
  int *piVar1;
  
  if (v % 5 == 4) {
    piVar1 = (int *)__cxa_allocate_exception(0x10);
    *(char **)(piVar1 + 2) = "risky";
    *piVar1 = v;
                    /* WARNING: Subroutine does not return */
                    /* try { // try from 004012f0 to 004012f4 has its CatchHandler @ 004012f5 */
    __cxa_throw(piVar1,&Failure::typeinfo,0);
  }
  return v * 2;
}

