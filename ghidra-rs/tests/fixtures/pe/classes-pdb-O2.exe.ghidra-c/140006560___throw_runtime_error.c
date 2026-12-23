
void __cdecl std::__1::__throw_runtime_error(char *param_1)

{
  runtime_error *this;
  
  this = __cxa_allocate_exception(0x10);
  runtime_error::runtime_error(this,param_1);
                    /* WARNING: Subroutine does not return */
  __cxa_throw(this,(type_info *)&_ZTISt13runtime_error,runtime_error::~runtime_error);
}

