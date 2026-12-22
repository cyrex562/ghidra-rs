
long _catalog_find(char *param_1)

{
  char *unaff_r2;
  int iVar1;
  int iVar2;
  
                    /* local function entry for global function catalog_find at {@address 00100140}
                        */
  iVar1 = strcmp(unaff_r2,param_1);
  if (iVar1 == 0) {
    iVar1 = 0;
  }
  else {
    iVar1 = strcmp(unaff_r2 + 0x18,param_1);
    if (iVar1 == 0) {
      iVar1 = 1;
    }
    else {
      iVar2 = strcmp(unaff_r2 + 0x30,param_1);
      iVar1 = -1;
      if (iVar2 == 0) {
        iVar1 = 2;
      }
    }
  }
  return (long)iVar1;
}

