
undefined8 * FUN_1400c2060(longlong param_1,undefined8 *param_2)

{
  char cVar1;
  longlong lVar2;
  undefined8 *puVar3;
  
  if (param_2 == (undefined8 *)0x0) {
    puVar3 = (undefined8 *)FUN_140002c10(0x78);
    if (puVar3 == (undefined8 *)0x0) {
LAB_1400c214b:
      if ((*(char *)(param_1 + 99) == '\0') && (*(char *)(param_1 + 100) == '\0')) {
        *(undefined1 *)(param_1 + 99) = 1;
        if (0 < *(int *)(param_1 + 0xe4)) {
          *(undefined4 *)(param_1 + 0x198) = 1;
        }
        *(int *)(param_1 + 0x1a0) = *(int *)(param_1 + 0x1a0) + 1;
        *(undefined2 *)(param_1 + 0x1a4) = 0;
        if (*(longlong *)(param_1 + 0x160) != 0) {
          *(undefined4 *)(*(longlong *)(param_1 + 0x160) + 0x18) = 7;
        }
      }
      return (undefined8 *)0x0;
    }
    puVar3[0xc] = 0;
    puVar3[0xd] = 0;
    puVar3[10] = 0;
    puVar3[0xb] = 0;
    puVar3[8] = 0;
    puVar3[9] = 0;
    puVar3[6] = 0;
    puVar3[7] = 0;
    puVar3[4] = 0;
    puVar3[5] = 0;
    puVar3[2] = 0;
    puVar3[3] = 0;
    *puVar3 = 0;
    puVar3[1] = 0;
    puVar3[0xe] = 0;
    cVar1 = *(char *)(puVar3 + 0xe);
  }
  else {
    lVar2 = param_2[1];
    *(undefined8 *)(lVar2 + 8) = *param_2;
    puVar3 = *(undefined8 **)(lVar2 + 0x48);
    if (puVar3 == (undefined8 *)0x0) {
      puVar3 = (undefined8 *)FUN_140002c10(0x78);
      if (puVar3 == (undefined8 *)0x0) {
        *(undefined8 *)(lVar2 + 0x48) = 0;
        *(code **)(lVar2 + 0x50) = FUN_1400437e0;
        goto LAB_1400c214b;
      }
      puVar3[0xc] = 0;
      puVar3[0xd] = 0;
      puVar3[10] = 0;
      puVar3[0xb] = 0;
      puVar3[8] = 0;
      puVar3[9] = 0;
      puVar3[6] = 0;
      puVar3[7] = 0;
      puVar3[4] = 0;
      puVar3[5] = 0;
      puVar3[2] = 0;
      puVar3[3] = 0;
      *puVar3 = 0;
      puVar3[1] = 0;
      puVar3[0xe] = 0;
      *(undefined8 **)(lVar2 + 0x48) = puVar3;
      *(code **)(lVar2 + 0x50) = FUN_1400437e0;
    }
    cVar1 = *(char *)(puVar3 + 0xe);
  }
  if (cVar1 == '\0') {
    puVar3[0xb] = 0;
    puVar3[0xc] = 0;
    puVar3[9] = 0;
    puVar3[10] = 0;
    puVar3[7] = 0;
    puVar3[8] = 0;
    puVar3[5] = 0;
    puVar3[6] = 0;
    puVar3[3] = 0;
    puVar3[4] = 0;
    puVar3[1] = 0;
    puVar3[2] = 0;
    *(undefined1 *)((longlong)puVar3 + 0x71) = 1;
  }
  return puVar3;
}

