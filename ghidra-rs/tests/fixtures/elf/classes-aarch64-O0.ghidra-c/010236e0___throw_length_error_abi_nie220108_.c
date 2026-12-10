
/* WARNING: Unknown calling convention -- yet parameter storage is locked */
/* std::__throw_length_error[abi:nie220108](char const*) */

void std::__throw_length_error_abi_nie220108_(char *param_1)

{
  length_error *this;
  
  this = __cxa_allocate_exception(0x10);
                    /* try { // try from 01023700 to 01023703 has its CatchHandler @ 01023720 */
  length_error::length_error_abi_nie220108_(this,param_1);
                    /* WARNING: Subroutine does not return */
  __cxa_throw(this,(type_info *)&length_error::typeinfo,logic_error::~logic_error);
}

