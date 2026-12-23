
/* WARNING: Unknown calling convention -- yet parameter storage is locked */
/* std::__throw_bad_array_new_length[abi:nie220108]() */

void std::__throw_bad_array_new_length_abi_nie220108_(void)

{
  bad_array_new_length *this;
  
  this = (bad_array_new_length *)___cxa_allocate_exception(8);
  bad_array_new_length::bad_array_new_length(this);
                    /* WARNING: Subroutine does not return */
  ___cxa_throw(this,&bad_array_new_length::typeinfo,bad_array_new_length::~bad_array_new_length);
}

