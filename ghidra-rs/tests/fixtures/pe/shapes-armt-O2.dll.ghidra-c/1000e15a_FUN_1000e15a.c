
undefined1 * FUN_1000e15a(void)

{
  undefined1 *puVar1;
  uint uVar2;
  undefined8 in_d0;
  undefined1 local_28 [8];
  undefined1 local_20 [8];
  double local_18 [2];
  
  puVar1 = (undefined1 *)((uint)((ulonglong)in_d0 >> 0x20) & 0x7fffffff);
  if (puVar1 < 0x3fe921fc) {
    if (puVar1 < 0x3e500000) {
      if (puVar1 < 0x100000) {
        puVar1 = local_28;
      }
      else {
        puVar1 = local_20;
      }
    }
  }
  else if (puVar1 < 0x7ff00000) {
    uVar2 = FUN_10005b30(local_18);
    puVar1 = (undefined1 *)(uVar2 & 3);
    switch(puVar1) {
    case (undefined1 *)0x0:
      break;
    case (undefined1 *)0x1:
      break;
    case (undefined1 *)0x2:
      break;
    case (undefined1 *)0x3:
    }
  }
  return puVar1;
}

