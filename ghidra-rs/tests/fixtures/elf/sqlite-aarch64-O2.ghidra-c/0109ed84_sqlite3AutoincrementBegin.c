
void sqlite3AutoincrementBegin(long *param_1)

{
  byte *pbVar1;
  int iVar2;
  byte bVar3;
  char cVar4;
  char cVar5;
  int iVar6;
  undefined8 *puVar7;
  long lVar8;
  long lVar9;
  long lVar10;
  long lVar11;
  long *plVar12;
  undefined8 uVar13;
  long *plVar14;
  long lVar15;
  
  plVar14 = (long *)param_1[0x13];
  if (plVar14 != (long *)0x0) {
    plVar12 = (long *)param_1[2];
    lVar15 = *param_1;
    do {
      iVar2 = *(int *)((long)plVar14 + 0x14);
      sqlite3OpenTable(param_1,0,(long)(int)plVar14[2],
                       *(undefined8 *)
                        (*(long *)(*(long *)(lVar15 + 0x20) + (long)(int)plVar14[2] * 0x20 + 0x18) +
                        0x68),100);
      iVar6 = (int)plVar12[0x13];
      uVar13 = *(undefined8 *)plVar14[1];
      if (iVar6 < *(int *)((long)plVar12 + 0x9c)) {
        puVar7 = (undefined8 *)(plVar12[0x12] + (long)iVar6 * 0x18);
        *(int *)(plVar12 + 0x13) = iVar6 + 1;
        *puVar7 = 0x74;
        *(int *)(puVar7 + 1) = iVar2 + -1;
        *(undefined4 *)((long)puVar7 + 0xc) = 0;
        puVar7[2] = 0;
      }
      else {
        iVar6 = growOp3(plVar12,0x74,0,iVar2 + -1,0);
      }
      if (*(char *)(*plVar12 + 99) == '\0') {
        if (iVar6 < 0) {
          iVar6 = (int)plVar12[0x13] + -1;
        }
        vdbeChangeP4Full(plVar12,plVar12[0x12] + (long)iVar6 * 0x18,uVar13,0);
      }
      iVar6 = (int)plVar12[0x13];
      if (*(int *)((long)plVar12 + 0x9c) < iVar6 + 0xc) {
        iVar6 = growOpArray(plVar12);
        if (iVar6 != 0) {
          return;
        }
        iVar6 = (int)plVar12[0x13];
      }
      lVar9 = plVar12[0x12];
      lVar8 = lVar9 + (long)iVar6 * 0x18;
      lVar11 = 0;
      lVar10 = (long)iVar6 * 0x18;
      do {
        pbVar1 = (byte *)(lVar9 + lVar10);
        bVar3 = (&sqlite3AutoincrementBegin_autoInc)[lVar11];
        cVar4 = (&DAT_0100ba2d)[lVar11];
        cVar5 = (&DAT_0100ba2e)[lVar11];
        *pbVar1 = bVar3;
        *(int *)(pbVar1 + 4) = (int)cVar4;
        *(int *)(pbVar1 + 8) = (int)cVar5;
        if (((sqlite3OpcodeProperty[bVar3] & 1) != 0) && (0 < cVar5)) {
          *(int *)(pbVar1 + 8) = (int)plVar12[0x13] + (int)cVar5;
        }
        cVar4 = (&DAT_0100ba2f)[lVar11];
        lVar11 = lVar11 + 4;
        lVar10 = lVar10 + 0x18;
        pbVar1[1] = 0;
        pbVar1[0x10] = 0;
        pbVar1[0x11] = 0;
        pbVar1[0x12] = 0;
        pbVar1[0x13] = 0;
        pbVar1[0x14] = 0;
        pbVar1[0x15] = 0;
        pbVar1[0x16] = 0;
        pbVar1[0x17] = 0;
        *(int *)(pbVar1 + 0xc) = (int)cVar4;
        pbVar1[2] = 0;
        pbVar1[3] = 0;
      } while ((int)lVar11 != 0x30);
      *(int *)(plVar12 + 0x13) = (int)plVar12[0x13] + 0xc;
      if (lVar9 == 0) {
        return;
      }
      *(int *)(lVar8 + 0x3c) = iVar2;
      *(undefined2 *)(lVar8 + 0x4a) = 0x10;
      *(int *)(lVar8 + 0x68) = iVar2 + 1;
      iVar6 = *(int *)((long)param_1 + 0x34);
      *(int *)(lVar8 + 8) = iVar2;
      *(int *)(lVar8 + 0xc) = iVar2 + 2;
      *(int *)(lVar8 + 0x4c) = iVar2 + -1;
      *(int *)(lVar8 + 0x54) = iVar2;
      *(int *)(lVar8 + 0x84) = iVar2;
      *(int *)(lVar8 + 0x94) = iVar2;
      *(int *)(lVar8 + 0xac) = iVar2;
      *(int *)(lVar8 + 0xb0) = iVar2 + 2;
      *(int *)(lVar8 + 0xf8) = iVar2;
      if (iVar6 == 0) {
        *(undefined4 *)((long)param_1 + 0x34) = 1;
      }
      plVar14 = (long *)*plVar14;
    } while (plVar14 != (long *)0x0);
  }
  return;
}

