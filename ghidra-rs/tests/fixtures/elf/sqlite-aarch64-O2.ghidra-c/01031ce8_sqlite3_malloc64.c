
undefined8 sqlite3_malloc64(undefined8 param_1)

{
  int iVar1;
  undefined8 uVar2;
  
  iVar1 = sqlite3_initialize();
  if (iVar1 == 0) {
    uVar2 = sqlite3Malloc(param_1);
    return uVar2;
  }
  return 0;
}

