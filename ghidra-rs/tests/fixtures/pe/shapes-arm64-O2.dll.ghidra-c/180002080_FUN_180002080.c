
ulonglong FUN_180002080(ulonglong param_1)

{
  uint uVar1;
  uint uVar2;
  undefined8 *puVar3;
  
  if ((DAT_180030140 & 1) != 0) {
    return param_1;
  }
  DAT_180030140 = 1;
  uVar2 = 0xffffffff;
  do {
    uVar1 = uVar2 + 2;
    uVar2 = uVar2 + 1;
  } while ((&DAT_18002c250)[uVar1] != 0);
  if (uVar2 != 0) {
    puVar3 = &DAT_18002c250 + uVar2;
    do {
      uVar2 = uVar2 - 1;
      (*(code *)*puVar3)();
      puVar3 = puVar3 + -1;
    } while (uVar2 != 0);
  }
  uVar2 = atexit((_func_5014 *)&LAB_180001fdc);
  return (ulonglong)uVar2;
}

