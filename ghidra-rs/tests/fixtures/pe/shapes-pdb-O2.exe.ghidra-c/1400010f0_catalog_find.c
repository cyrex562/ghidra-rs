
int __cdecl catalog_find(char *param_1)

{
  int iVar1;
  
  iVar1 = strcmp(catalog[0].name,param_1);
  if (iVar1 == 0) {
    iVar1 = 0;
  }
  else {
    iVar1 = strcmp(catalog[1].name,param_1);
    if (iVar1 == 0) {
      iVar1 = 1;
    }
    else {
      iVar1 = strcmp(catalog[2].name,param_1);
      iVar1 = (uint)(iVar1 == 0) * 3 + -1;
    }
  }
  return iVar1;
}

