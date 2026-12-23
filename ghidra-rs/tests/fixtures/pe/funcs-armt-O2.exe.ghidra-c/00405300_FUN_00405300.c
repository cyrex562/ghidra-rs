
undefined1 * FUN_00405300(undefined1 *param_1)

{
  undefined1 *puVar1;
  uint uVar2;
  undefined1 local_18 [4];
  undefined1 local_14 [4];
  double local_10;
  
  uVar2 = (uint)param_1 & 0x7fffffff;
  puVar1 = param_1;
  if (uVar2 < 0x3f490fdb) {
    if (uVar2 < 0x39800000) {
      if (uVar2 < 0x800000) {
        puVar1 = local_18;
      }
      else {
        puVar1 = local_14;
      }
    }
  }
  else if (((0x407b53d1 < uVar2) && (0x40e231d5 < uVar2)) &&
          (puVar1 = (undefined1 *)(uVar2 >> 0x17), (undefined1 *)(uVar2 >> 0x17) < 0xff)) {
    uVar2 = FUN_004059c8((float)param_1,&local_10);
    puVar1 = (undefined1 *)(uVar2 << 0x1f);
  }
  return puVar1;
}

