
undefined8 sqlite3_malloc(int param_1)

{
  int iVar1;
  undefined8 uVar2;
  
  iVar1 = sqlite3_initialize();
  if ((param_1 < 1) || (iVar1 != 0)) {
    return 0;
  }
  uVar2 = sqlite3Malloc((long)param_1);
  return uVar2;
}

