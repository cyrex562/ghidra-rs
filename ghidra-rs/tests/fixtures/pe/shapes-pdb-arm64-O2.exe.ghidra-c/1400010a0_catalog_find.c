
int catalog_find(char *param_1)

{
  int iVar1;
  int iVar2;
  
  iVar1 = strcmp(catalog[0].name,param_1);
  iVar2 = 0;
  if (iVar1 != 0) {
    iVar2 = strcmp(catalog[1].name,param_1);
    if (iVar2 == 0) {
      iVar2 = 1;
    }
    else {
      iVar1 = strcmp(catalog[2].name,param_1);
      iVar2 = 2;
      if (iVar1 != 0) {
        iVar2 = -1;
      }
    }
  }
  return iVar2;
}

