
ulong catalog_find(undefined8 param_1)

{
  long lVar1;
  ulong uVar2;
  
  gp = &__global_pointer_;
  lVar1 = FUN_ram_01002900(&catalog,param_1);
  uVar2 = 0;
  if (lVar1 != 0) {
    lVar1 = FUN_ram_01002900(&DAT_ram_01004b38,param_1);
    if (lVar1 == 0) {
      uVar2 = 1;
    }
    else {
      lVar1 = FUN_ram_01002900(s__washer_ram_01004b4f + 1,param_1);
      uVar2 = (ulong)(lVar1 == 0) - 1 | 2;
    }
  }
  return uVar2;
}

