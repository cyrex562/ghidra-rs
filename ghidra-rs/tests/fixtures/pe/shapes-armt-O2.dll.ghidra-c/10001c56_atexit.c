
int atexit(_func_4879 *param_1)

{
  int iVar1;
  
                    /* 0x1c57  3  atexit */
                    /* WARNING: Could not recover jumptable at 0x1002bd5e. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  iVar1 = _register_onexit_function(&DAT_100360c4,param_1);
  return iVar1;
}

