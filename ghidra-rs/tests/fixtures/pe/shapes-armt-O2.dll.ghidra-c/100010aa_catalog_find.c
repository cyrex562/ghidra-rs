
undefined4 catalog_find(char *param_1)

{
  int iVar1;
  undefined4 uVar2;
  
                    /* 0x10ab  4  catalog_find */
  iVar1 = strcmp(&DAT_10036010,param_1);
  if (iVar1 == 0) {
    uVar2 = 0;
  }
  else {
    iVar1 = strcmp(&DAT_10036028,param_1);
    if (iVar1 == 0) {
      uVar2 = 1;
    }
    else {
      iVar1 = strcmp(s__washer_1003603f + 1,param_1);
      uVar2 = 0xffffffff;
      if (iVar1 == 0) {
        uVar2 = 2;
      }
    }
  }
  return uVar2;
}

