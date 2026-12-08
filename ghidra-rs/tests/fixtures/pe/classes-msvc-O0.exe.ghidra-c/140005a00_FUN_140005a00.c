
int FUN_140005a00(longlong param_1)

{
  int iVar1;
  longlong lVar2;
  
  if (DAT_140009268 == -1) {
    iVar1 = _crt_atexit();
  }
  else {
    iVar1 = _register_onexit_function(&DAT_140009268);
  }
  lVar2 = 0;
  if (iVar1 == 0) {
    lVar2 = param_1;
  }
  return (lVar2 != 0) - 1;
}

