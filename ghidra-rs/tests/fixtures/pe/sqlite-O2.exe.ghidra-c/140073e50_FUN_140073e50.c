
void FUN_140073e50(ulonglong *param_1)

{
  int iVar1;
  byte *pbVar2;
  byte bVar3;
  char cVar4;
  int iVar5;
  longlong *plVar6;
  ulonglong uVar7;
  longlong *plVar8;
  longlong lVar9;
  int iVar10;
  undefined8 uVar11;
  longlong lVar12;
  byte *pbVar13;
  longlong *plVar14;
  
  plVar14 = (longlong *)param_1[0x13];
  if (plVar14 != (longlong *)0x0) {
    plVar6 = (longlong *)param_1[2];
    uVar7 = *param_1;
    do {
      iVar5 = *(int *)((longlong)plVar14 + 0x14);
      FUN_1400741f0(param_1,0,(int)plVar14[2],
                    *(undefined8 **)
                     (*(longlong *)
                       (*(longlong *)(uVar7 + 0x20) + 0x18 + (longlong)(int)plVar14[2] * 0x20) +
                     0x68),100);
      iVar1 = iVar5 + -1;
      plVar8 = *(longlong **)plVar14[1];
      iVar10 = (int)plVar6[0x13];
      if (iVar10 < *(int *)((longlong)plVar6 + 0x9c)) {
        lVar12 = (longlong)iVar10;
        *(int *)(plVar6 + 0x13) = iVar10 + 1;
        lVar9 = plVar6[0x12];
        *(undefined8 *)(lVar9 + lVar12 * 0x18) = 0x74;
        *(int *)(lVar9 + 8 + lVar12 * 0x18) = iVar1;
        *(undefined4 *)(lVar9 + 0xc + lVar12 * 0x18) = 0;
        *(undefined8 *)(lVar9 + 0x10 + lVar12 * 0x18) = 0;
      }
      else {
        iVar10 = FUN_1400535b0((longlong)plVar6,0x74,0,iVar1,0);
      }
      if (*(char *)(*plVar6 + 99) == '\0') {
        if (iVar10 < 0) {
          iVar10 = (int)plVar6[0x13] + -1;
        }
        FUN_1400537b0(plVar6,(longlong)iVar10 * 0x18 + plVar6[0x12],plVar8,0);
      }
      iVar10 = (int)plVar6[0x13];
      if (*(int *)((longlong)plVar6 + 0x9c) < iVar10 + 0xc) {
        uVar11 = FUN_140053640((longlong)plVar6);
        if ((int)uVar11 != 0) {
          return;
        }
        iVar10 = (int)plVar6[0x13];
      }
      lVar9 = plVar6[0x12];
      pbVar2 = (byte *)(lVar9 + (longlong)iVar10 * 0x18);
      lVar12 = 0;
      pbVar13 = pbVar2;
      do {
        bVar3 = (&DAT_1401044c0)[lVar12];
        *pbVar13 = bVar3;
        *(int *)(pbVar13 + 4) = (int)(char)(&DAT_1401044c1)[lVar12];
        cVar4 = (&DAT_1401044c2)[lVar12];
        *(int *)(pbVar13 + 8) = (int)cVar4;
        if ((((&DAT_140100250)[bVar3] & 1) != 0) && ('\0' < cVar4)) {
          *(int *)(pbVar13 + 8) = (int)cVar4 + (int)plVar6[0x13];
        }
        *(int *)(pbVar13 + 0xc) = (int)(char)(&DAT_1401044c3)[lVar12];
        pbVar13[1] = 0;
        pbVar13[0x10] = 0;
        pbVar13[0x11] = 0;
        pbVar13[0x12] = 0;
        pbVar13[0x13] = 0;
        pbVar13[0x14] = 0;
        pbVar13[0x15] = 0;
        pbVar13[0x16] = 0;
        pbVar13[0x17] = 0;
        pbVar13[2] = 0;
        pbVar13[3] = 0;
        pbVar13 = pbVar13 + 0x18;
        lVar12 = lVar12 + 4;
      } while ((int)lVar12 != 0x30);
      *(int *)(plVar6 + 0x13) = (int)plVar6[0x13] + 0xc;
      if (lVar9 == 0) {
        return;
      }
      *(int *)(pbVar2 + 8) = iVar5;
      *(int *)(pbVar2 + 0xc) = iVar5 + 2;
      *(int *)(pbVar2 + 0x3c) = iVar5;
      *(int *)(pbVar2 + 0x4c) = iVar1;
      *(int *)(pbVar2 + 0x54) = iVar5;
      pbVar2[0x4a] = 0x10;
      pbVar2[0x4b] = 0;
      *(int *)(pbVar2 + 0x68) = iVar5 + 1;
      *(int *)(pbVar2 + 0x84) = iVar5;
      *(int *)(pbVar2 + 0x94) = iVar5;
      *(int *)(pbVar2 + 0xb0) = iVar5 + 2;
      *(int *)(pbVar2 + 0xac) = iVar5;
      *(int *)(pbVar2 + 0xf8) = iVar5;
      if (*(int *)((longlong)param_1 + 0x34) == 0) {
        *(undefined4 *)((longlong)param_1 + 0x34) = 1;
      }
      plVar14 = (longlong *)*plVar14;
    } while (plVar14 != (longlong *)0x0);
  }
  return;
}

