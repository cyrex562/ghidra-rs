
void __cdecl std::__throw_bad_array_new_length(void)

{
  bad_array_new_length *this;
  
  this = __cxa_allocate_exception(8);
  bad_array_new_length::bad_array_new_length(this);
                    /* WARNING: Subroutine does not return */
  __cxa_throw(this,(type_info *)&_ZTISt20bad_array_new_length,exception::~exception);
}

