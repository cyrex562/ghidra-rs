
undefined8 sqlite3_realloc64(undefined8 param_1,undefined8 param_2)

{
  int iVar1;
  undefined8 uVar2;
  
  iVar1 = sqlite3_initialize();
  if (iVar1 == 0) {
    uVar2 = sqlite3Realloc(param_1,param_2);
    return uVar2;
  }
  return 0;
}

