
int catalog_find(char *param_1)

{
  int iVar1;
  
  iVar1 = strcmp(&catalog,param_1);
  if (iVar1 == 0) {
    iVar1 = 0;
  }
  else {
    iVar1 = strcmp(&DAT_00100e28,param_1);
    if (iVar1 == 0) {
      iVar1 = 1;
    }
    else {
      iVar1 = strcmp(s__washer_00100e3f + 1,param_1);
      iVar1 = (uint)(iVar1 == 0) * 3 + -1;
    }
  }
  return iVar1;
}

