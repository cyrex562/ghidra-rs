
undefined4 catalog_find(char *param_1)

{
  int iVar1;
  undefined4 uVar2;
  
  iVar1 = strcmp(&catalog,param_1);
  if (iVar1 == 0) {
    uVar2 = 0;
  }
  else {
    iVar1 = strcmp(&DAT_00010ff0,param_1);
    if (iVar1 == 0) {
      uVar2 = 1;
    }
    else {
      iVar1 = strcmp(s_washer_00011008,param_1);
      uVar2 = 2;
      if (iVar1 != 0) {
        uVar2 = 0xffffffff;
      }
    }
  }
  return uVar2;
}

