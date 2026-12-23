
undefined4 FUN_1400010a0(char *param_1)

{
  int iVar1;
  undefined4 uVar2;
  
  iVar1 = strcmp(&DAT_14002f010,param_1);
  uVar2 = 0;
  if (iVar1 != 0) {
    iVar1 = strcmp(&DAT_14002f028,param_1);
    if (iVar1 == 0) {
      uVar2 = 1;
    }
    else {
      iVar1 = strcmp(s__washer_14002f03f + 1,param_1);
      uVar2 = 2;
      if (iVar1 != 0) {
        uVar2 = 0xffffffff;
      }
    }
  }
  return uVar2;
}

