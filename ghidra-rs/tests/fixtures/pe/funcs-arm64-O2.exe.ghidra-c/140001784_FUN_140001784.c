
void FUN_140001784(void)

{
  uint uVar1;
  uint uVar2;
  undefined8 *puVar3;
  
  uVar2 = 0xffffffff;
  do {
    uVar1 = uVar2 + 2;
    uVar2 = uVar2 + 1;
  } while ((&DAT_14002c340)[uVar1] != 0);
  if (uVar2 != 0) {
    puVar3 = &DAT_14002c340 + uVar2;
    do {
      uVar2 = uVar2 - 1;
      (*(code *)*puVar3)();
      puVar3 = puVar3 + -1;
    } while (uVar2 != 0);
  }
  _crt_atexit(&LAB_140001748);
  return;
}

