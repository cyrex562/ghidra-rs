
undefined4 _catalog_find(char *param_1)

{
  int iVar1;
  undefined4 uVar2;
  
  iVar1 = _strcmp(&_catalog,param_1);
  uVar2 = 0;
  if (iVar1 != 0) {
    iVar1 = _strcmp(&DAT_100008090,param_1);
    if (iVar1 == 0) {
      uVar2 = 1;
    }
    else {
      iVar1 = _strcmp(s__washer_1000080a7 + 1,param_1);
      uVar2 = 2;
      if (iVar1 != 0) {
        uVar2 = 0xffffffff;
      }
    }
  }
  return uVar2;
}

