
undefined8 renameColumnExprCb(long *param_1,char *param_2)

{
  int iVar1;
  undefined8 *puVar2;
  undefined8 *puVar3;
  long lVar4;
  undefined8 *puVar5;
  undefined8 uVar6;
  
  puVar2 = (undefined8 *)param_1[5];
  if (*param_2 == -0x5a) {
    if (*(int *)((long)puVar2 + 0xc) != (int)*(short *)(param_2 + 0x30)) {
      return 0;
    }
    if ((param_2[7] & 3U) != 0) {
      return 0;
    }
    if (puVar2[2] != *(long *)(param_2 + 0x40)) {
      return 0;
    }
    lVar4 = *param_1;
    puVar3 = *(undefined8 **)(lVar4 + 0x188);
    if (puVar3 == (undefined8 *)0x0) {
      return 0;
    }
    if ((char *)*puVar3 == param_2) goto LAB_010eedb4;
    do {
      puVar5 = puVar3;
      puVar3 = (undefined8 *)puVar5[3];
      if (puVar3 == (undefined8 *)0x0) {
        return 0;
      }
    } while ((char *)*puVar3 != param_2);
  }
  else {
    if (*param_2 != 'M') {
      return 0;
    }
    if (*(int *)((long)puVar2 + 0xc) != (int)*(short *)(param_2 + 0x30)) {
      return 0;
    }
    lVar4 = *param_1;
    if (*(long *)(lVar4 + 0xa8) != puVar2[2]) {
      return 0;
    }
    puVar3 = *(undefined8 **)(lVar4 + 0x188);
    if (puVar3 == (undefined8 *)0x0) {
      return 0;
    }
    if ((char *)*puVar3 == param_2) {
LAB_010eedb4:
      puVar5 = (undefined8 *)(lVar4 + 0x188);
      goto LAB_010eedb8;
    }
    do {
      puVar5 = puVar3;
      puVar3 = (undefined8 *)puVar5[3];
      if (puVar3 == (undefined8 *)0x0) {
        return 0;
      }
    } while ((char *)*puVar3 != param_2);
  }
  if (puVar2 == (undefined8 *)0x0) {
    return 0;
  }
  puVar5 = puVar5 + 3;
LAB_010eedb8:
  *puVar5 = puVar3[3];
  iVar1 = *(int *)(puVar2 + 1);
  uVar6 = *puVar2;
  *puVar2 = puVar3;
  puVar3[3] = uVar6;
  *(int *)(puVar2 + 1) = iVar1 + 1;
  return 0;
}

