
void FUN_1400c5de0(undefined8 *param_1,ulonglong param_2,longlong *param_3,longlong param_4)

{
  byte bVar1;
  double *pdVar2;
  longlong lVar3;
  bool bVar4;
  uint uVar5;
  int iVar6;
  undefined8 uVar7;
  uint *puVar8;
  double dVar9;
  longlong *plVar10;
  uint uVar11;
  ulonglong uVar12;
  uint *puVar13;
  
  uVar7 = FUN_1400020d0(param_1,param_2,param_3,param_4);
  if ((int)uVar7 == 0) {
    puVar8 = (uint *)FUN_140002c10((longlong)((int)param_2 * 4 + 1));
    if (puVar8 != (uint *)0x0) {
      puVar13 = puVar8;
      if (0 < (int)param_2) {
        uVar12 = 0;
        do {
          pdVar2 = (double *)param_3[uVar12];
          dVar9 = pdVar2[1];
          if (((ulonglong)dVar9 & 0x24) == 0) {
            if (((ulonglong)dVar9 & 8) != 0) {
              dVar9 = (double)FUN_140034140(*pdVar2);
              goto LAB_1400c5ee1;
            }
            uVar11 = 0;
            if ((((ulonglong)dVar9 & 0x12) != 0) && (pdVar2[2] != 0.0)) {
              dVar9 = (double)FUN_140034180((longlong)pdVar2);
              goto LAB_1400c5ee1;
            }
LAB_1400c5efb:
            *(byte *)puVar13 = (byte)uVar11;
            puVar13 = (uint *)((longlong)puVar13 + 1);
          }
          else {
            dVar9 = *pdVar2;
LAB_1400c5ee1:
            uVar11 = 0xfffd;
            if ((ulonglong)dVar9 < 0x110000) {
              uVar5 = SUB84(dVar9,0);
              uVar11 = uVar5 & 0x1fffff;
              if (uVar11 < 0x80) goto LAB_1400c5efb;
              if (uVar11 < 0x800) {
                *(byte *)puVar13 = (byte)((ulonglong)dVar9 >> 6) | 0xc0;
                *(byte *)((longlong)puVar13 + 1) = SUB81(dVar9,0) & 0x3f | 0x80;
                puVar13 = (uint *)((longlong)puVar13 + 2);
              }
              else {
                if (uVar11 < 0x10000) goto LAB_1400c5e70;
                *puVar13 = (uVar5 << 0x18 |
                           (uVar5 & 0x3fc0) << 10 |
                           (uint)((ulonglong)dVar9 >> 0x12) & 0xff |
                           (uint)((ulonglong)dVar9 >> 4) & 0xff00) & 0x3f3f3fff | 0x808080f0;
                puVar13 = puVar13 + 1;
              }
            }
            else {
LAB_1400c5e70:
              *(byte *)puVar13 = (byte)(uVar11 >> 0xc) | 0xe0;
              *(byte *)((longlong)puVar13 + 1) = (byte)(uVar11 >> 6) & 0x3f | 0x80;
              *(byte *)((longlong)puVar13 + 2) = (byte)uVar11 & 0x3f | 0x80;
              puVar13 = (uint *)((longlong)puVar13 + 3);
            }
          }
          uVar12 = uVar12 + 1;
        } while ((param_2 & 0xffffffff) != uVar12);
      }
      if (((longlong)puVar13 - (longlong)puVar8 & 0xffffffff80000000U) == 0) {
        FUN_14000d700(param_1,(undefined8 *)puVar8,(int)((longlong)puVar13 - (longlong)puVar8),
                      '\x01',FUN_140002d50);
        return;
      }
      if (DAT_14011ca28 != 0) {
        iVar6 = (*DAT_14011ca60)(puVar8);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar6;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(puVar8);
      *(undefined4 *)((longlong)param_1 + 0x24) = 0x12;
      plVar10 = (longlong *)*param_1;
      if (plVar10[5] == 0) {
        bVar4 = false;
        bVar1 = *(byte *)((longlong)plVar10 + 9);
      }
      else {
        bVar4 = *(int *)(plVar10[5] + 0x88) < 0x16;
        bVar1 = *(byte *)((longlong)plVar10 + 9);
      }
      if (((bVar1 & 0x24) != 0) || ((int)plVar10[4] != 0)) {
        FUN_140032b50(plVar10);
      }
      plVar10[2] = (longlong)"string or blob too big";
      plVar10[6] = 0;
      *(undefined4 *)((longlong)plVar10 + 0xc) = 0x16;
      *(undefined2 *)(plVar10 + 1) = 0xa02;
      *(undefined1 *)((longlong)plVar10 + 10) = 1;
      if (!bVar4) {
        return;
      }
      if (plVar10[5] == 0) {
        return;
      }
      lVar3 = *(longlong *)(plVar10[5] + 0x160);
      if (lVar3 == 0) {
        return;
      }
      *(undefined4 *)(lVar3 + 0x18) = 0x12;
      *(int *)(lVar3 + 0x30) = *(int *)(lVar3 + 0x30) + 1;
      return;
    }
  }
  plVar10 = (longlong *)*param_1;
  if ((*(byte *)((longlong)plVar10 + 9) & 0x24) == 0) {
    *(undefined2 *)(plVar10 + 1) = 1;
  }
  else {
    FUN_140032c20(plVar10);
    plVar10 = (longlong *)*param_1;
  }
  *(undefined4 *)((longlong)param_1 + 0x24) = 7;
  lVar3 = plVar10[5];
  if ((*(char *)(lVar3 + 99) == '\0') && (*(char *)(lVar3 + 100) == '\0')) {
    *(undefined1 *)(lVar3 + 99) = 1;
    if (0 < *(int *)(lVar3 + 0xe4)) {
      *(undefined4 *)(lVar3 + 0x198) = 1;
    }
    *(int *)(lVar3 + 0x1a0) = *(int *)(lVar3 + 0x1a0) + 1;
    *(undefined2 *)(lVar3 + 0x1a4) = 0;
    if (*(longlong *)(lVar3 + 0x160) != 0) {
      *(undefined4 *)(*(longlong *)(lVar3 + 0x160) + 0x18) = 7;
    }
  }
  return;
}

