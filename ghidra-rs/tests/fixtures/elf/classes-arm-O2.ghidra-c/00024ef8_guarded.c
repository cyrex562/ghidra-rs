
/* guarded(int) */

int guarded(int param_1)

{
  int *thrown_object;
  
  if (param_1 % 5 == 4) {
    thrown_object = __cxa_allocate_exception(8);
    *thrown_object = param_1;
    thrown_object[1] = (int)"risky";
                    /* WARNING: Subroutine does not return */
    __cxa_throw(thrown_object,(type_info *)&Failure::typeinfo,(_func_void_void_ptr *)0x0);
  }
  return param_1 << 1;
}

