
ulong catalog_find(char *param_1)

{
  int iVar1;
  ulong uVar2;
  
  iVar1 = strcmp(&catalog,param_1);
  uVar2 = 0;
  if (iVar1 != 0) {
    iVar1 = strcmp(&DAT_ram_00100ac8,param_1);
    if (iVar1 == 0) {
      uVar2 = 1;
    }
    else {
      iVar1 = strcmp(s__washer_ram_00100adf + 1,param_1);
      uVar2 = (ulong)(iVar1 == 0) - 1 | 2;
    }
  }
  return uVar2;
}

