
void pcache1TruncateUnsafe(long param_1,uint param_2)

{
  uint uVar1;
  long lVar2;
  long lVar3;
  long lVar4;
  undefined8 *puVar5;
  long *plVar6;
  ulong uVar7;
  ulong uVar8;
  
  uVar1 = *(uint *)(param_1 + 0x3c);
  if (*(uint *)(param_1 + 0x2c) - param_2 < uVar1) {
    uVar8 = (ulong)param_2 % (ulong)uVar1;
    uVar7 = (ulong)*(uint *)(param_1 + 0x2c) % (ulong)uVar1;
  }
  else {
    uVar8 = (ulong)(uVar1 >> 1);
    uVar7 = (ulong)((uVar1 >> 1) - 1);
  }
  do {
    plVar6 = (long *)(*(long *)(param_1 + 0x40) + uVar8 * 8);
    while (puVar5 = (undefined8 *)*plVar6, puVar5 != (undefined8 *)0x0) {
      while (param_2 <= *(uint *)(puVar5 + 2)) {
        lVar2 = puVar5[3];
        *(int *)(param_1 + 0x38) = *(int *)(param_1 + 0x38) + -1;
        lVar3 = puVar5[4];
        *plVar6 = lVar2;
        lVar2 = puVar5[5];
        if (lVar2 != 0) {
          lVar4 = puVar5[6];
          *(long *)(lVar4 + 0x28) = lVar2;
          *(long *)(lVar2 + 0x30) = lVar4;
          puVar5[5] = 0;
          *(int *)(lVar3 + 0x34) = *(int *)(lVar3 + 0x34) + -1;
        }
        if (*(short *)((long)puVar5 + 0x14) == 0) {
          pcache1Free(*puVar5);
        }
        else {
          puVar5[3] = *(undefined8 *)(lVar3 + 0x48);
          *(undefined8 **)(lVar3 + 0x48) = puVar5;
        }
        **(int **)(lVar3 + 8) = **(int **)(lVar3 + 8) + -1;
        puVar5 = (undefined8 *)*plVar6;
        if (puVar5 == (undefined8 *)0x0) goto LAB_0040b7a4;
      }
      plVar6 = puVar5 + 3;
    }
LAB_0040b7a4:
    if ((int)uVar8 == (int)uVar7) {
      return;
    }
    uVar8 = (ulong)((int)uVar8 + 1) % (ulong)*(uint *)(param_1 + 0x3c);
  } while( true );
}

