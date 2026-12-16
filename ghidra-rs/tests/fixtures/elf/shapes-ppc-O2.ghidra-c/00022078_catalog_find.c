
undefined4 catalog_find(c_char *param_1)

{
  c_int cVar1;
  undefined4 uVar2;
  
  cVar1 = strcmp(&catalog,param_1);
  if (cVar1 == 0) {
    uVar2 = 0;
  }
  else {
    cVar1 = strcmp(&DAT_00048f50,param_1);
    if (cVar1 == 0) {
      uVar2 = 1;
    }
    else {
      cVar1 = strcmp((c_char *)s_washer_00048f68,param_1);
      uVar2 = 2;
      if (cVar1 != 0) {
        uVar2 = 0xffffffff;
      }
    }
  }
  return uVar2;
}

