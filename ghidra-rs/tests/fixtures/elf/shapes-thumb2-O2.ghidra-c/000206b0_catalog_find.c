
undefined4 catalog_find(char *param_1)

{
  int iVar1;
  undefined4 uVar2;
  
  iVar1 = strcmp(&catalog,param_1);
  if (iVar1 == 0) {
    return 0;
  }
  iVar1 = strcmp(&DAT_00041578,param_1);
  if (iVar1 == 0) {
    return 1;
  }
  iVar1 = strcmp(s__washer_0004158f + 1,param_1);
  uVar2 = 0xffffffff;
  if (iVar1 == 0) {
    uVar2 = 2;
  }
  return uVar2;
}

