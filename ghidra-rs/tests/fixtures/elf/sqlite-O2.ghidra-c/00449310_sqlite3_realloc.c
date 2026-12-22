
undefined8 sqlite3_realloc(undefined8 param_1,int param_2)

{
  int iVar1;
  undefined8 uVar2;
  
  iVar1 = sqlite3_initialize();
  if (iVar1 != 0) {
    return 0;
  }
  iVar1 = 0;
  if (-1 < param_2) {
    iVar1 = param_2;
  }
  uVar2 = sqlite3Realloc(param_1,(long)iVar1);
  return uVar2;
}

