
void __cdecl
__mingw_raise_matherr(int param_1,char *param_2,double param_3,double param_4,double param_5)

{
  _exception local_28;
  
  if (stUserMathErr != (_func___cdecl_int__exception_ptr *)0x0) {
    local_28.type = param_1;
    local_28.name = param_2;
    local_28.arg1 = param_3;
    local_28.arg2 = param_4;
    local_28.retval = param_5;
    (*stUserMathErr)(&local_28);
  }
  return;
}

