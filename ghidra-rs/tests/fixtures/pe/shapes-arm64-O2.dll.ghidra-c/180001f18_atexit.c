
int atexit(_func_5014 *param_1)

{
  int iVar1;
  
                    /* 0x1f18  3  atexit */
  iVar1 = _register_onexit_function(&DAT_18002f0f0,param_1);
  return iVar1;
}

