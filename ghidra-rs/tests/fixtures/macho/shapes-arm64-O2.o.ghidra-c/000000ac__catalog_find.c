
undefined4 _catalog_find(char *param_1)

{
  int iVar1;
  undefined4 uVar2;
  
  iVar1 = _strcmp(&_catalog,param_1);
  uVar2 = 0;
  if (iVar1 != 0) {
    iVar1 = _strcmp(&DAT_00000b10,param_1);
    if (iVar1 == 0) {
      uVar2 = 1;
    }
    else {
      iVar1 = _strcmp(s__washer_00000b27 + 1,param_1);
      uVar2 = 2;
      if (iVar1 != 0) {
        uVar2 = 0xffffffff;
      }
    }
  }
  return uVar2;
}

