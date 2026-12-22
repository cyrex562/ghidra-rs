
ulong catalog_find(undefined8 param_1)

{
  long lVar1;
  ulong uVar2;
  
  lVar1 = FUN_ram_01011f90(&catalog,param_1);
  if (lVar1 == 0) {
    uVar2 = 0;
  }
  else {
    lVar1 = FUN_ram_01011f90(&DAT_ram_010321c0,param_1);
    if (lVar1 == 0) {
      uVar2 = 1;
    }
    else {
      lVar1 = FUN_ram_01011f90(s__washer_ram_010321d7 + 1,param_1);
      uVar2 = -(ulong)(lVar1 != 0) | 2;
    }
  }
  return uVar2;
}

