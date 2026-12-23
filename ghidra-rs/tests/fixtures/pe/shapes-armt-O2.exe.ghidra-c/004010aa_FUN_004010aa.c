
undefined4 FUN_004010aa(char *param_1)

{
  int iVar1;
  undefined4 uVar2;
  
  iVar1 = strcmp(&DAT_00437010,param_1);
  if (iVar1 == 0) {
    uVar2 = 0;
  }
  else {
    iVar1 = strcmp(&DAT_00437028,param_1);
    if (iVar1 == 0) {
      uVar2 = 1;
    }
    else {
      iVar1 = strcmp(s__washer_0043703f + 1,param_1);
      uVar2 = 0xffffffff;
      if (iVar1 == 0) {
        uVar2 = 2;
      }
    }
  }
  return uVar2;
}

