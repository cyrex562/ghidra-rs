
/* risky(int) */

int risky(int param_1)

{
  Failure *this;
  
  if (param_1 % 5 == 4) {
    this = __cxa_allocate_exception(0x10);
                    /* try { // try from 0102188c to 01021897 has its CatchHandler @ 010218b0 */
    Failure::Failure(this,param_1,"risky");
                    /* WARNING: Subroutine does not return */
    __cxa_throw(this,(type_info *)&Failure::typeinfo,(_func_void_void_ptr *)0x0);
  }
  return param_1 << 1;
}

