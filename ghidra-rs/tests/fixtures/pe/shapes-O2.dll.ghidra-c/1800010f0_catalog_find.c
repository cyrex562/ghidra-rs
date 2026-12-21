
int catalog_find(char *param_1)

{
  int iVar1;
  
                    /* 0x10f0  4  catalog_find */
  iVar1 = strcmp(&DAT_180037010,param_1);
  if (iVar1 == 0) {
    iVar1 = 0;
  }
  else {
    iVar1 = strcmp(&DAT_180037028,param_1);
    if (iVar1 == 0) {
      iVar1 = 1;
    }
    else {
      iVar1 = strcmp(s__washer_18003703f + 1,param_1);
      iVar1 = (uint)(iVar1 == 0) * 3 + -1;
    }
  }
  return iVar1;
}

