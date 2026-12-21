
int __cdecl atexit(_func_4879 *param_1)

{
  int iVar1;
  
                    /* 0x2010  3  atexit */
  iVar1 = register_onexit_function(&DAT_100400c4,param_1);
  return iVar1;
}

