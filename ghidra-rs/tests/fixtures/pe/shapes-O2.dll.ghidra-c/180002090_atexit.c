
int __cdecl atexit(_func_5014 *param_1)

{
  int iVar1;
  
                    /* 0x2090  3  atexit */
  iVar1 = _register_onexit_function(&DAT_1800370f0,param_1);
  return iVar1;
}

