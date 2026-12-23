
intptr_t guarded(intptr_t v)

{
  int *thrown_object;
  int in_ECX;
  
                    /* Unresolved local var: Failure * f@[???] */
  if (in_ECX % 5 == 4) {
    thrown_object = __cxa_allocate_exception(8);
    *thrown_object = in_ECX;
    thrown_object[1] = (int)"risky";
                    /* try { // try from 0001bc76 to 0001bc8f has its CatchHandler @ 0001bc90 */
                    /* WARNING: Subroutine does not return */
    __cxa_throw(thrown_object,(type_info *)&Failure::typeinfo,(_func_void_void_ptr *)0x0);
  }
  return in_ECX * 2;
}

