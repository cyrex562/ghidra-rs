
int FUN_180002018(void)

{
  uint uVar1;
  int iVar2;
  uint uVar3;
  undefined8 *puVar4;
  
  uVar3 = 0xffffffff;
  do {
    uVar1 = uVar3 + 2;
    uVar3 = uVar3 + 1;
  } while ((&DAT_18002c250)[uVar1] != 0);
  if (uVar3 != 0) {
    puVar4 = &DAT_18002c250 + uVar3;
    do {
      uVar3 = uVar3 - 1;
      (*(code *)*puVar4)();
      puVar4 = puVar4 + -1;
    } while (uVar3 != 0);
  }
  iVar2 = atexit((_func_5014 *)&LAB_180001fdc);
  return iVar2;
}

