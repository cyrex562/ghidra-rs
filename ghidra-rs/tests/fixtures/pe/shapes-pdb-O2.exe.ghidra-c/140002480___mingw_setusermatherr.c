
void __cdecl __mingw_setusermatherr(_func___cdecl_int__exception_ptr *param_1)

{
  stUserMathErr = param_1;
  __setusermatherr();
  return;
}

