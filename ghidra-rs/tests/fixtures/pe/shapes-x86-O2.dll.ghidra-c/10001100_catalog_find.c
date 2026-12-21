
int __cdecl catalog_find(char *param_1)

{
  int iVar1;
  
                    /* 0x1100  4  catalog_find */
  iVar1 = strcmp(&DAT_10040010,param_1);
  if (iVar1 == 0) {
    iVar1 = 0;
  }
  else {
    iVar1 = strcmp(&DAT_10040028,param_1);
    if (iVar1 == 0) {
      iVar1 = 1;
    }
    else {
      iVar1 = strcmp(s__washer_1004003f + 1,param_1);
      iVar1 = (uint)(iVar1 == 0) * 3 + -1;
    }
  }
  return iVar1;
}

