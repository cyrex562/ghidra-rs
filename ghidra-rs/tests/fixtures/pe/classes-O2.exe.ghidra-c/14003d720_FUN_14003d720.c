
undefined8 FUN_14003d720(longlong param_1)

{
  longlong *plVar1;
  undefined8 uVar2;
  byte bVar3;
  
  if (*(char *)(param_1 + 0x20) == '\0') {
    *(undefined1 *)(param_1 + 0x20) = 1;
    plVar1 = *(longlong **)(param_1 + 0x18);
    bVar3 = *(byte *)((longlong)plVar1 + 10) >> 2 & 3;
    if (bVar3 == 2) {
      uVar2 = (**(code **)(*plVar1 + 0x10))(plVar1);
    }
    else {
      uVar2 = CONCAT71((int7)((ulonglong)plVar1 >> 8),bVar3 == 0);
    }
    *(undefined1 *)(param_1 + 0x20) = 0;
  }
  else {
    uVar2 = 0;
  }
  return uVar2;
}

