
void __cdecl
__mingw_raise_matherr(int param_1,char *param_2,double param_3,double param_4,double param_5)

{
  _exception local_30;
  
  if (stUserMathErr != (_func___cdecl_int__exception_ptr *)0x0) {
    local_30.retval = param_5;
    local_30.type = param_1;
    local_30.name = param_2;
    local_30.arg1 = param_3;
    local_30.arg2 = param_4;
    (*stUserMathErr)(&local_30);
  }
  return;
}

