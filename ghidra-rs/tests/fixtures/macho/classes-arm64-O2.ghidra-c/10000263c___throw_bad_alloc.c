
/* WARNING: Unknown calling convention -- yet parameter storage is locked */
/* std::__throw_bad_alloc() */

void std::__throw_bad_alloc(void)

{
  bad_alloc *this;
  undefined8 uVar1;
  
  this = (bad_alloc *)___cxa_allocate_exception(8);
  uVar1 = bad_alloc::bad_alloc(this);
                    /* WARNING: Subroutine does not return */
  ___cxa_throw(uVar1,PTR_typeinfo_100028060,PTR__bad_alloc_100028050);
}

