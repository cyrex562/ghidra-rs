
ulong catalog_find(undefined8 param_1)

{
  long lVar1;
  ulong uVar2;
  
  lVar1 = FUN_ram_0010020c(0x100000,param_1);
  if (lVar1 == 0) {
    uVar2 = 0;
  }
  else {
    lVar1 = FUN_ram_00100220(0x100018,param_1);
    if (lVar1 == 0) {
      uVar2 = 1;
    }
    else {
      lVar1 = FUN_ram_00100234(0x100030,param_1);
      uVar2 = -(ulong)(lVar1 != 0) | 2;
    }
  }
  return uVar2;
}

