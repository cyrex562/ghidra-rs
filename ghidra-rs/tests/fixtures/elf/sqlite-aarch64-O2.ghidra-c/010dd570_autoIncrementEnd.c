
void autoIncrementEnd(long *param_1)

{
  int iVar1;
  int iVar2;
  byte bVar3;
  long lVar4;
  int iVar5;
  undefined4 *puVar6;
  long lVar7;
  long *plVar8;
  long lVar9;
  long lVar10;
  int iVar11;
  
  plVar8 = (long *)param_1[0x13];
  if (plVar8 != (long *)0x0) {
    lVar7 = param_1[2];
    lVar10 = *param_1;
    do {
      lVar4 = plVar8[2];
      iVar2 = *(int *)((long)plVar8 + 0x14);
      lVar9 = *(long *)(lVar10 + 0x20);
      if (*(char *)((long)param_1 + 0x1f) == '\0') {
        iVar11 = (int)param_1[7] + 1;
        *(int *)(param_1 + 7) = iVar11;
      }
      else {
        bVar3 = *(char *)((long)param_1 + 0x1f) - 1;
        *(byte *)((long)param_1 + 0x1f) = bVar3;
        iVar11 = *(int *)((long)param_1 + (ulong)bVar3 * 4 + 200);
      }
      iVar5 = *(int *)(lVar7 + 0x98);
      if (iVar5 < *(int *)(lVar7 + 0x9c)) {
        puVar6 = (undefined4 *)(*(long *)(lVar7 + 0x90) + (long)iVar5 * 0x18);
        *(int *)(lVar7 + 0x98) = iVar5 + 1;
        *puVar6 = 0x37;
        puVar6[1] = iVar2 + 2;
        puVar6[2] = iVar5 + 7;
        puVar6[3] = iVar2;
        *(undefined8 *)(puVar6 + 4) = 0;
      }
      else {
        growOp3(lVar7,0x37,iVar2 + 2,iVar5 + 7,iVar2);
      }
      sqlite3OpenTable(param_1,0,(int)plVar8[2],
                       *(undefined8 *)(*(long *)(lVar9 + (long)(int)lVar4 * 0x20 + 0x18) + 0x68),
                       0x65);
      iVar5 = *(int *)(lVar7 + 0x98);
      if (*(int *)(lVar7 + 0x9c) < iVar5 + 5) {
        iVar5 = growOpArray(lVar7);
        if (iVar5 != 0) {
          return;
        }
        iVar5 = *(int *)(lVar7 + 0x98);
      }
      puVar6 = (undefined4 *)(*(long *)(lVar7 + 0x90) + (long)iVar5 * 0x18);
      iVar1 = iVar2 + 1;
      puVar6[2] = iVar5 + 2;
      puVar6[3] = 0;
      *puVar6 = 0x33;
      *(undefined8 *)(puVar6 + 4) = 0;
      *(undefined8 *)((long)puVar6 + 0x21) = 0;
      *(undefined8 *)((long)puVar6 + 0x19) = 0;
      *(undefined8 *)(puVar6 + 10) = 0;
      puVar6[0xc] = 0x5f;
      *(undefined8 *)(puVar6 + 0x10) = 0;
      *(undefined8 *)((long)puVar6 + 0x51) = 0;
      *(undefined8 *)((long)puVar6 + 0x49) = 0;
      *(undefined8 *)(puVar6 + 0x16) = 0;
      *(undefined8 *)((long)puVar6 + 0x69) = 0;
      *(undefined8 *)((long)puVar6 + 0x61) = 0;
      *(undefined8 *)(puVar6 + 0x1c) = 0;
      *(undefined1 *)(puVar6 + 6) = 0x7d;
      iVar5 = *(int *)(lVar7 + 0x98);
      *(undefined1 *)(puVar6 + 0x12) = 0x7e;
      *(undefined1 *)(puVar6 + 0x18) = 0x78;
      puVar6[0xd] = iVar2 + -1;
      puVar6[0xe] = 2;
      *(int *)(lVar7 + 0x98) = iVar5 + 5;
      puVar6[1] = iVar1;
      puVar6[8] = iVar1;
      puVar6[0xf] = iVar11;
      puVar6[0x14] = iVar11;
      puVar6[0x15] = iVar1;
      *(undefined2 *)((long)puVar6 + 0x4a) = 8;
      if ((iVar11 != 0) && (bVar3 = *(byte *)((long)param_1 + 0x1f), bVar3 < 8)) {
        *(int *)((long)param_1 + (ulong)bVar3 * 4 + 200) = iVar11;
        *(byte *)((long)param_1 + 0x1f) = bVar3 + 1;
      }
      plVar8 = (long *)*plVar8;
    } while (plVar8 != (long *)0x0);
  }
  return;
}

