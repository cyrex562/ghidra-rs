
undefined8 * FUN_14007f8f0(longlong param_1,undefined8 param_2,undefined8 *param_3)

{
  undefined8 *puVar1;
  longlong lVar2;
  undefined8 *puVar3;
  char *pcVar4;
  undefined8 *puVar5;
  ulonglong uVar6;
  
  if (param_3 == (undefined8 *)0x0) {
    return (undefined8 *)0x0;
  }
  if (param_1 == 0) {
    puVar1 = (undefined8 *)FUN_140002c10(0x90);
LAB_14007f99c:
    if (puVar1 == (undefined8 *)0x0) {
      return (undefined8 *)0x0;
    }
  }
  else {
    if (*(ushort *)(param_1 + 0x1a4) < 0x90) {
      if (*(int *)(param_1 + 0x1a0) == 0) {
        *(int *)(param_1 + 0x1b4) = *(int *)(param_1 + 0x1b4) + 1;
      }
      else if (*(char *)(param_1 + 99) != '\0') {
        return (undefined8 *)0x0;
      }
LAB_14007f98f:
      puVar1 = (undefined8 *)FUN_14001d200(param_1,0x90);
      goto LAB_14007f99c;
    }
    puVar1 = *(undefined8 **)(param_1 + 0x1c8);
    if (puVar1 == (undefined8 *)0x0) {
      puVar1 = *(undefined8 **)(param_1 + 0x1c0);
      if (puVar1 == (undefined8 *)0x0) {
        *(int *)(param_1 + 0x1b8) = *(int *)(param_1 + 0x1b8) + 1;
        goto LAB_14007f98f;
      }
      *(undefined8 *)(param_1 + 0x1c0) = *puVar1;
    }
    else {
      *(undefined8 *)(param_1 + 0x1c8) = *puVar1;
    }
    *(int *)(param_1 + 0x1b0) = *(int *)(param_1 + 0x1b0) + 1;
  }
  puVar1[0x10] = 0;
  puVar1[0x11] = 0;
  puVar1[0xe] = 0;
  puVar1[0xf] = 0;
  puVar1[0xc] = 0;
  puVar1[0xd] = 0;
  puVar1[10] = 0;
  puVar1[0xb] = 0;
  puVar1[8] = 0;
  puVar1[9] = 0;
  puVar1[6] = 0;
  puVar1[7] = 0;
  puVar1[4] = 0;
  puVar1[5] = 0;
  puVar1[2] = 0;
  puVar1[3] = 0;
  *puVar1 = 0;
  puVar1[1] = 0;
  puVar5 = (undefined8 *)*param_3;
  if (puVar5 == (undefined8 *)0x0) {
LAB_14007fa27:
    puVar3 = (undefined8 *)0x0;
  }
  else {
    lVar2 = FUN_1400d1d60((longlong)puVar5);
    uVar6 = lVar2 + 1;
    if (param_1 == 0) {
      puVar3 = (undefined8 *)FUN_140002c10(uVar6);
    }
    else {
      puVar3 = FUN_14001cfd0(param_1,uVar6);
    }
    if (puVar3 == (undefined8 *)0x0) goto LAB_14007fa27;
    FUN_1400d2d90(puVar3,puVar5,uVar6);
  }
  *puVar1 = puVar3;
  puVar5 = (undefined8 *)param_3[1];
  if (puVar5 != (undefined8 *)0x0) {
    lVar2 = FUN_1400d1d60((longlong)puVar5);
    uVar6 = lVar2 + 1;
    if (param_1 == 0) {
      puVar3 = (undefined8 *)FUN_140002c10(uVar6);
    }
    else {
      puVar3 = FUN_14001cfd0(param_1,uVar6);
    }
    if (puVar3 != (undefined8 *)0x0) {
      FUN_1400d2d90(puVar3,puVar5,uVar6);
      goto LAB_14007fa7a;
    }
  }
  puVar3 = (undefined8 *)0x0;
LAB_14007fa7a:
  puVar1[1] = puVar3;
  if ((char *)param_3[9] == (char *)0x0) {
    pcVar4 = (char *)0x0;
  }
  else {
    pcVar4 = FUN_14007fd20(param_1,(char *)param_3[9],0,(undefined8 *)0x0);
  }
  puVar1[9] = pcVar4;
  puVar1[10] = param_3[10];
  pcVar4 = (char *)0x0;
  puVar5 = FUN_14007f0d0(param_1,(int *)param_3[2],0);
  puVar1[2] = puVar5;
  puVar5 = FUN_14007f0d0(param_1,(int *)param_3[3],0);
  puVar1[3] = puVar5;
  *(undefined1 *)(puVar1 + 4) = *(undefined1 *)(param_3 + 4);
  *(undefined1 *)((longlong)puVar1 + 0x22) = *(undefined1 *)((longlong)param_3 + 0x22);
  *(undefined1 *)((longlong)puVar1 + 0x21) = *(undefined1 *)((longlong)param_3 + 0x21);
  *(undefined1 *)((longlong)puVar1 + 0x24) = *(undefined1 *)((longlong)param_3 + 0x24);
  *(undefined4 *)(puVar1 + 0xc) = *(undefined4 *)(param_3 + 0xc);
  *(undefined4 *)((longlong)puVar1 + 0x7c) = *(undefined4 *)((longlong)param_3 + 0x7c);
  puVar1[0xb] = param_3[0xb];
  *(undefined1 *)((longlong)puVar1 + 0x8c) = *(undefined1 *)((longlong)param_3 + 0x8c);
  if ((char *)param_3[5] != (char *)0x0) {
    pcVar4 = FUN_14007fd20(param_1,(char *)param_3[5],0,(undefined8 *)0x0);
  }
  puVar1[5] = pcVar4;
  if ((char *)param_3[6] == (char *)0x0) {
    pcVar4 = (char *)0x0;
  }
  else {
    pcVar4 = FUN_14007fd20(param_1,(char *)param_3[6],0,(undefined8 *)0x0);
  }
  puVar1[6] = pcVar4;
  puVar1[0xe] = param_2;
  *(undefined1 *)((longlong)puVar1 + 0x23) = *(undefined1 *)((longlong)param_3 + 0x23);
  return puVar1;
}

