
void __cdecl std::__1::__throw_length_error(char *param_1)

{
  length_error *this;
  
  this = __cxa_allocate_exception(0x10);
  length_error::length_error(this,param_1);
                    /* WARNING: Subroutine does not return */
  __cxa_throw(this,(type_info *)&_ZTISt12length_error,logic_error::~logic_error);
}

