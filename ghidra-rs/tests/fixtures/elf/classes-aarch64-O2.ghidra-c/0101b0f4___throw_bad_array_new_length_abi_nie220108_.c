
/* WARNING: Unknown calling convention -- yet parameter storage is locked */
/* std::__throw_bad_array_new_length[abi:nie220108]() */

void std::__throw_bad_array_new_length_abi_nie220108_(void)

{
  bad_array_new_length *this;
  
  this = __cxa_allocate_exception(8);
  bad_array_new_length::bad_array_new_length(this);
                    /* WARNING: Subroutine does not return */
  __cxa_throw(this,(type_info *)&bad_array_new_length::typeinfo,exception::~exception);
}

