
undefined8 FUN_14003d660(longlong param_1)

{
  undefined8 *puVar1;
  undefined8 uVar2;
  byte bVar3;
  
  if (*(char *)(param_1 + 0x20) == '\0') {
    *(undefined1 *)(param_1 + 0x20) = 1;
    puVar1 = *(undefined8 **)(param_1 + 0x18);
    bVar3 = *(byte *)((longlong)puVar1 + 9) >> 6;
    if (bVar3 == 2) {
      uVar2 = (**(code **)*puVar1)(puVar1);
    }
    else {
      uVar2 = CONCAT71((int7)((ulonglong)puVar1 >> 8),bVar3 == 0);
    }
    *(undefined1 *)(param_1 + 0x20) = 0;
  }
  else {
    uVar2 = 0;
  }
  return uVar2;
}

