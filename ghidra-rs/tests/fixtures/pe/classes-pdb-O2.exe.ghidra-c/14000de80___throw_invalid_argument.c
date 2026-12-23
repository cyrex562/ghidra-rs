
void __cdecl std::__1::__throw_invalid_argument(char *param_1)

{
  invalid_argument *this;
  
  this = __cxa_allocate_exception(0x10);
  invalid_argument::invalid_argument(this,param_1);
                    /* WARNING: Subroutine does not return */
  __cxa_throw(this,(type_info *)&_ZTISt16invalid_argument,logic_error::~logic_error);
}

