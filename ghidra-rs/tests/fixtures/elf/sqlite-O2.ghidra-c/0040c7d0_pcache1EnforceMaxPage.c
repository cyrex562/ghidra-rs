
void pcache1EnforceMaxPage(long *param_1)

{
  uint uVar1;
  long lVar2;
  undefined8 *puVar3;
  long lVar4;
  long lVar5;
  long lVar6;
  undefined8 *puVar7;
  undefined8 *puVar8;
  long *plVar9;
  
  lVar2 = *param_1;
  if (*(uint *)(lVar2 + 8) < *(uint *)(lVar2 + 0x14)) {
    do {
      puVar3 = *(undefined8 **)(lVar2 + 0x48);
      if (*(short *)((long)puVar3 + 0x16) != 0) break;
      lVar4 = puVar3[5];
      lVar5 = puVar3[6];
      lVar6 = puVar3[4];
      *(long *)(lVar5 + 0x28) = lVar4;
      *(long *)(lVar4 + 0x30) = lVar5;
      uVar1 = *(uint *)(puVar3 + 2);
      puVar3[5] = 0;
      *(int *)(lVar6 + 0x34) = *(int *)(lVar6 + 0x34) + -1;
      plVar9 = (long *)(*(long *)(lVar6 + 0x40) +
                       ((ulong)uVar1 % (ulong)*(uint *)(lVar6 + 0x3c)) * 8);
      puVar8 = (undefined8 *)*plVar9;
      if (puVar3 != puVar8) {
        do {
          puVar7 = puVar8;
          puVar8 = (undefined8 *)puVar7[3];
        } while (puVar3 != puVar8);
        plVar9 = puVar7 + 3;
      }
      *plVar9 = puVar8[3];
      *(int *)(lVar6 + 0x38) = *(int *)(lVar6 + 0x38) + -1;
      if (*(short *)((long)puVar3 + 0x14) == 0) {
        pcache1Free(*puVar3);
      }
      else {
        puVar3[3] = *(undefined8 *)(lVar6 + 0x48);
        *(undefined8 **)(lVar6 + 0x48) = puVar3;
      }
      **(int **)(lVar6 + 8) = **(int **)(lVar6 + 8) + -1;
    } while (*(uint *)(lVar2 + 8) < *(uint *)(lVar2 + 0x14));
  }
  if (((int)param_1[7] == 0) && (param_1[10] != 0)) {
    sqlite3_free();
    *(undefined1 (*) [16])(param_1 + 9) = (undefined1  [16])0x0;
  }
  return;
}

