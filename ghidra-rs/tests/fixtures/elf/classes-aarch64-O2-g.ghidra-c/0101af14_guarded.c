
int guarded(int v)

{
  int *thrown_object;
  
                    /* Unresolved local var: Failure * f@[???] */
  if (v % 5 == 4) {
    thrown_object = __cxa_allocate_exception(0x10);
    *thrown_object = v;
    *(char **)(thrown_object + 2) = "risky";
                    /* try { // try from 0101af70 to 0101af7f has its CatchHandler @ 0101af80 */
                    /* WARNING: Subroutine does not return */
    __cxa_throw(thrown_object,(type_info *)&Failure::typeinfo,(_func_void_void_ptr *)0x0);
  }
  return v << 1;
}

