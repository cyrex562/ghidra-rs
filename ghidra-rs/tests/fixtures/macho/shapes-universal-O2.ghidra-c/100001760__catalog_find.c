
int _catalog_find(char *param_1)

{
  int iVar1;
  
  iVar1 = _strcmp(&_catalog,param_1);
  if (iVar1 == 0) {
    iVar1 = 0;
  }
  else {
    iVar1 = _strcmp(&DAT_100004088,param_1);
    if (iVar1 == 0) {
      iVar1 = 1;
    }
    else {
      iVar1 = _strcmp(s__washer_10000409f + 1,param_1);
      iVar1 = (uint)(iVar1 == 0) * 3 + -1;
    }
  }
  return iVar1;
}

