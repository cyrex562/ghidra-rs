
/* WARNING: Unknown calling convention -- yet parameter storage is locked */
/* std::__throw_length_error[abi:nie220108](char const*) */

void std::__throw_length_error_abi_nie220108_(char *param_1)

{
  length_error *this;
  
  this = (length_error *)___cxa_allocate_exception(0x10);
  length_error::length_error_abi_nie220108_(this,param_1);
                    /* WARNING: Subroutine does not return */
  ___cxa_throw(this,&length_error::typeinfo,length_error::~length_error);
}

