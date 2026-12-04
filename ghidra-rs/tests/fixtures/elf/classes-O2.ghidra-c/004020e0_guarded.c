
/* guarded(int) */

int guarded(int param_1)

{
  int *piVar1;
  
  if (param_1 % 5 == 4) {
    piVar1 = (int *)__cxa_allocate_exception(0x10);
    *(char **)(piVar1 + 2) = "risky";
    *piVar1 = param_1;
                    /* WARNING: Subroutine does not return */
                    /* try { // try from 004012f0 to 004012f4 has its CatchHandler @ 004012f5 */
    __cxa_throw(piVar1,&Failure::typeinfo,0);
  }
  return param_1 * 2;
}

