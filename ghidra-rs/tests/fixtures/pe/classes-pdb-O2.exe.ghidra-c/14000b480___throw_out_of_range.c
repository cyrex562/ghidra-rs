
void __cdecl std::__1::__throw_out_of_range(char *param_1)

{
  out_of_range *this;
  
  this = __cxa_allocate_exception(0x10);
  out_of_range::out_of_range(this,param_1);
                    /* WARNING: Subroutine does not return */
  __cxa_throw(this,(type_info *)&_ZTISt12out_of_range,logic_error::~logic_error);
}

