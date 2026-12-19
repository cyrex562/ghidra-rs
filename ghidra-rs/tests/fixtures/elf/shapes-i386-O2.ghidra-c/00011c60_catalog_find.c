
uint catalog_find(char *param_1)

{
  int iVar1;
  uint uVar2;
  
  iVar1 = strcmp(&catalog,param_1);
  if (iVar1 == 0) {
    uVar2 = 0;
  }
  else {
    iVar1 = strcmp(&DAT_00014bb0,param_1);
    if (iVar1 == 0) {
      uVar2 = 1;
    }
    else {
      iVar1 = strcmp(s__washer_00014bc7 + 1,param_1);
      uVar2 = -(uint)(iVar1 != 0) | 2;
    }
  }
  return uVar2;
}

