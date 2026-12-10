
/* guarded(int) */

int guarded(int param_1)

{
  int *thrown_object;
  
  if (param_1 % 5 == 4) {
    thrown_object = __cxa_allocate_exception(0x10);
    *thrown_object = param_1;
    *(char **)(thrown_object + 2) = "risky";
                    /* try { // try from 0101af70 to 0101af7f has its CatchHandler @ 0101af80 */
                    /* WARNING: Subroutine does not return */
    __cxa_throw(thrown_object,(type_info *)&Failure::typeinfo,(_func_void_void_ptr *)0x0);
  }
  return param_1 << 1;
}

