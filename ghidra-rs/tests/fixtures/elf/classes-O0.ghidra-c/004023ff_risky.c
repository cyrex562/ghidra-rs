
/* risky(int) */

int risky(int param_1)

{
  Failure *this;
  
  if (param_1 % 5 == 4) {
    this = (Failure *)__cxa_allocate_exception(0x10);
    Failure::Failure(this,param_1,"risky");
                    /* WARNING: Subroutine does not return */
    __cxa_throw(this,&Failure::typeinfo,0);
  }
  return param_1 * 2;
}

