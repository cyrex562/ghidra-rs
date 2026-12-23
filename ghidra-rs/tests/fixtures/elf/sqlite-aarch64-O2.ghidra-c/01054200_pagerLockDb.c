
undefined8 pagerLockDb(long param_1,uint param_2)

{
  byte bVar1;
  undefined8 uVar2;
  
  bVar1 = *(byte *)(param_1 + 0x16);
  if ((bVar1 != 5) && (param_2 < bVar1 || param_2 == bVar1)) {
    return 0;
  }
  if (*(char *)(param_1 + 0x11) == '\0') {
    uVar2 = (**(code **)(**(long **)(param_1 + 0x48) + 0x38))();
    if ((int)uVar2 != 0) {
      return uVar2;
    }
    bVar1 = *(byte *)(param_1 + 0x16);
  }
  if ((param_2 == 4) || (bVar1 != 5)) {
    *(char *)(param_1 + 0x16) = (char)param_2;
  }
  return 0;
}

