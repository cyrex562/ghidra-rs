
undefined4 catalog_find(char *param_1)

{
  int iVar1;
  undefined4 uVar2;
  
                    /* 0x10a0  4  catalog_find */
  iVar1 = strcmp(&DAT_18002f010,param_1);
  uVar2 = 0;
  if (iVar1 != 0) {
    iVar1 = strcmp(&DAT_18002f028,param_1);
    if (iVar1 == 0) {
      uVar2 = 1;
    }
    else {
      iVar1 = strcmp(s__washer_18002f03f + 1,param_1);
      uVar2 = 2;
      if (iVar1 != 0) {
        uVar2 = 0xffffffff;
      }
    }
  }
  return uVar2;
}

