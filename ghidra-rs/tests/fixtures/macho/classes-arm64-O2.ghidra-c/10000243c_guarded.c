
/* guarded(int) */

int guarded(int param_1)

{
  int *piVar1;
  
  if (param_1 % 5 == 4) {
    piVar1 = (int *)___cxa_allocate_exception(0x10);
    *piVar1 = param_1;
    *(char **)(piVar1 + 2) = "risky";
                    /* WARNING: Subroutine does not return */
    ___cxa_throw(piVar1,&Failure::typeinfo,0);
  }
  return param_1 << 1;
}

