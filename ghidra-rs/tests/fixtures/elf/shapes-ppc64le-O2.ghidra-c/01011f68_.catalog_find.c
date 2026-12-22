
long _catalog_find(c_char *param_1)

{
  c_int cVar1;
  int iVar2;
  
                    /* local function entry for global function catalog_find at {@address 01011f60}
                        */
  cVar1 = strcmp((c_char *)0x1030600,param_1);
  if (cVar1 == 0) {
    iVar2 = 0;
  }
  else {
    cVar1 = strcmp((c_char *)0x1030618,param_1);
    if (cVar1 == 0) {
      iVar2 = 1;
    }
    else {
      cVar1 = strcmp((c_char *)0x1030630,param_1);
      iVar2 = -1;
      if (cVar1 == 0) {
        iVar2 = 2;
      }
    }
  }
  return (long)iVar2;
}

