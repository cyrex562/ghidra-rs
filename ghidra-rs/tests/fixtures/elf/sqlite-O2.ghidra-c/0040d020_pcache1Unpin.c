
void pcache1Unpin(long *param_1,undefined8 *param_2,int param_3)

{
  long lVar1;
  long lVar2;
  undefined8 *puVar3;
  undefined8 *puVar4;
  long *plVar5;
  
  if ((param_3 == 0) && (lVar1 = *param_1, *(uint *)(lVar1 + 0x14) <= *(uint *)(lVar1 + 8))) {
    param_2[6] = lVar1 + 0x18;
    lVar2 = *(long *)(lVar1 + 0x40);
    param_2[5] = lVar2;
    *(undefined8 **)(lVar2 + 0x30) = param_2;
    *(undefined8 **)(lVar1 + 0x40) = param_2;
    *(int *)((long)param_1 + 0x34) = *(int *)((long)param_1 + 0x34) + 1;
    return;
  }
  lVar1 = param_2[4];
  plVar5 = (long *)(*(long *)(lVar1 + 0x40) +
                   ((ulong)*(uint *)(param_2 + 2) % (ulong)*(uint *)(lVar1 + 0x3c)) * 8);
  puVar4 = (undefined8 *)*plVar5;
  if (puVar4 != param_2) {
    do {
      puVar3 = puVar4;
      puVar4 = (undefined8 *)puVar3[3];
    } while (param_2 != puVar4);
    plVar5 = puVar3 + 3;
  }
  *plVar5 = puVar4[3];
  *(int *)(lVar1 + 0x38) = *(int *)(lVar1 + 0x38) + -1;
  if (*(short *)((long)param_2 + 0x14) == 0) {
    pcache1Free(*param_2);
    **(int **)(lVar1 + 8) = **(int **)(lVar1 + 8) + -1;
    return;
  }
  param_2[3] = *(undefined8 *)(lVar1 + 0x48);
  *(undefined8 **)(lVar1 + 0x48) = param_2;
  **(int **)(lVar1 + 8) = **(int **)(lVar1 + 8) + -1;
  return;
}

