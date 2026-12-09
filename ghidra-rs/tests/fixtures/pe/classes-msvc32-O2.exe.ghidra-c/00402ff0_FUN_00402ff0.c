
int __cdecl FUN_00402ff0(int param_1)

{
  int iVar1;
  int iVar2;
  
  if (DAT_00406200 == -1) {
    iVar1 = crt_atexit();
    iVar2 = 0;
    if (iVar1 == 0) {
      iVar2 = param_1;
    }
    return (iVar2 != 0) - 1;
  }
  iVar1 = register_onexit_function(&DAT_00406200,param_1);
  iVar2 = 0;
  if (iVar1 == 0) {
    iVar2 = param_1;
  }
  return (iVar2 != 0) - 1;
}

