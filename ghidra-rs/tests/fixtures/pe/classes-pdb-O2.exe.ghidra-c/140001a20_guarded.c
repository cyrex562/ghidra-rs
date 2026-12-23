
int __cdecl guarded(int param_1)

{
  int *piVar1;
  
  if (param_1 % 5 == 4) {
    piVar1 = __cxa_allocate_exception(0x10);
    *piVar1 = param_1;
    *(char **)(piVar1 + 2) = "risky";
                    /* WARNING: Subroutine does not return */
    __cxa_throw(piVar1,(type_info *)&_ZTI7Failure,(_func___cdecl_void_void_ptr *)0x0);
  }
  return param_1 * 2;
}

