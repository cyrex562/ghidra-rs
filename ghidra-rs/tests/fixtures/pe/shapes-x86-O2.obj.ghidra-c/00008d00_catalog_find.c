
/* catalog_find */

int __cdecl catalog_find(char *param_1)

{
  int iVar1;
  
  iVar1 = _strcmp(&_catalog,param_1);
  if (iVar1 == 0) {
    iVar1 = 0;
  }
  else {
    iVar1 = _strcmp(&DAT_00002128,param_1);
    if (iVar1 == 0) {
      iVar1 = 1;
    }
    else {
      iVar1 = _strcmp(s__washer_0000213f + 1,param_1);
      iVar1 = (uint)(iVar1 == 0) * 3 + -1;
    }
  }
  return iVar1;
}

