
void FUN_1400aa3c0(longlong *param_1,longlong param_2,undefined4 param_3,undefined4 param_4)

{
  byte bVar1;
  ushort uVar2;
  longlong *plVar3;
  longlong *plVar4;
  longlong lVar5;
  longlong lVar6;
  int iVar7;
  longlong lVar8;
  longlong *plVar9;
  undefined1 (*pauVar10) [16];
  ulonglong uVar11;
  ulonglong uVar12;
  longlong lVar13;
  uint uVar14;
  ulonglong uVar15;
  ulonglong uVar16;
  ulonglong uVar17;
  byte *pbVar18;
  ushort uVar19;
  ushort *puVar20;
  short sVar21;
  short sVar22;
  short sVar23;
  short sVar24;
  short sVar25;
  short sVar26;
  short sVar27;
  short sVar28;
  short sVar29;
  short sVar30;
  short sVar31;
  short sVar32;
  short sVar33;
  short sVar34;
  short sVar35;
  short sVar36;
  
  plVar3 = (longlong *)*param_1;
  plVar4 = (longlong *)plVar3[2];
  *(uint *)((longlong)param_1 + 0x44) = *(uint *)((longlong)param_1 + 0x44) | 1;
  iVar7 = (int)plVar4[0x13];
  lVar8 = (longlong)iVar7;
  if (iVar7 < *(int *)((longlong)plVar4 + 0x9c)) {
    *(int *)(plVar4 + 0x13) = iVar7 + 1;
    lVar5 = plVar4[0x12];
    *(undefined4 *)(lVar5 + lVar8 * 0x18) = 0x8b;
    *(undefined4 *)(lVar5 + 4 + lVar8 * 0x18) = param_4;
    *(undefined4 *)(lVar5 + 8 + lVar8 * 0x18) = 0;
    *(undefined4 *)(lVar5 + 0xc + lVar8 * 0x18) = param_3;
    *(undefined8 *)(lVar5 + 0x10 + lVar8 * 0x18) = 0;
    bVar1 = *(byte *)((longlong)param_1 + 0x3c);
  }
  else {
    FUN_1400535b0((longlong)plVar4,0x8b,param_4,0,param_3);
    bVar1 = *(byte *)((longlong)param_1 + 0x3c);
  }
  if ((bVar1 & 0x20) != 0) {
    plVar9 = (longlong *)plVar3[0x14];
    if ((longlong *)plVar3[0x14] == (longlong *)0x0) {
      plVar9 = plVar3;
    }
    if ((int)plVar9[0xe] == 0) {
      lVar8 = *(longlong *)(param_2 + 0x18);
      uVar11 = (longlong)*(short *)(lVar8 + 0x36) * 4 + 4;
      if (*plVar3 == 0) {
        pauVar10 = (undefined1 (*) [16])FUN_140002c10(uVar11);
      }
      else {
        pauVar10 = (undefined1 (*) [16])FUN_14001cfd0(*plVar3,uVar11);
      }
      if (pauVar10 != (undefined1 (*) [16])0x0) {
        FUN_1400d1de0(pauVar10,0,uVar11);
        *(int *)*pauVar10 = (int)*(short *)(lVar8 + 0x36);
        if (1 < *(ushort *)(param_2 + 0x60)) {
          uVar11 = (ulonglong)(*(ushort *)(param_2 + 0x60) - 1);
          lVar5 = *(longlong *)(param_2 + 8);
          uVar12 = 0;
          do {
            while( true ) {
              uVar2 = *(ushort *)(lVar5 + uVar12 * 2);
              uVar15 = (ulonglong)(short)uVar2;
              if (((longlong)uVar15 < 0) || ((*(uint *)(lVar8 + 0x30) & 0x20) == 0)) break;
              lVar6 = *(longlong *)(lVar8 + 8);
              if (uVar2 == 0) {
                uVar15 = 0;
                uVar19 = 0;
              }
              else {
                if (uVar2 < 4) {
                  uVar16 = 0;
                  uVar19 = 0;
                }
                else {
                  uVar14 = (uint)(short)uVar2;
                  if (uVar2 < 0x10) {
                    uVar19 = 0;
                    uVar17 = 0;
                  }
                  else {
                    uVar16 = (ulonglong)(uVar14 & 0x7ff0);
                    sVar21 = 0;
                    sVar22 = 0;
                    sVar24 = 0;
                    sVar23 = 0;
                    sVar25 = 0;
                    sVar26 = 0;
                    sVar27 = 0;
                    sVar28 = 0;
                    lVar13 = 0;
                    sVar29 = 0;
                    sVar30 = 0;
                    sVar31 = 0;
                    sVar32 = 0;
                    sVar33 = 0;
                    sVar34 = 0;
                    sVar35 = 0;
                    sVar36 = 0;
                    do {
                      sVar29 = sVar29 + ((*(ushort *)(lVar6 + 0x12 + lVar13) ^ 0xffff) >> 5 & 1);
                      sVar30 = sVar30 + ((*(ushort *)(lVar6 + 0x2a + lVar13) ^ 0xffff) >> 5 & 1);
                      sVar31 = sVar31 + ((*(ushort *)(lVar6 + 0x42 + lVar13) ^ 0xffff) >> 5 & 1);
                      sVar32 = sVar32 + ((*(ushort *)(lVar6 + 0x5a + lVar13) ^ 0xffff) >> 5 & 1);
                      sVar33 = sVar33 + ((*(ushort *)(lVar6 + 0x72 + lVar13) ^ 0xffff) >> 5 & 1);
                      sVar34 = sVar34 + ((*(ushort *)(lVar6 + 0x8a + lVar13) ^ 0xffff) >> 5 & 1);
                      sVar35 = sVar35 + ((*(ushort *)(lVar6 + 0xa2 + lVar13) ^ 0xffff) >> 5 & 1);
                      sVar36 = sVar36 + ((*(ushort *)(lVar6 + 0xba + lVar13) ^ 0xffff) >> 5 & 1);
                      sVar21 = sVar21 + ((*(ushort *)(lVar6 + 0xd2 + lVar13) ^ 0xffff) >> 5 & 1);
                      sVar22 = sVar22 + ((*(ushort *)(lVar6 + 0xea + lVar13) ^ 0xffff) >> 5 & 1);
                      sVar24 = sVar24 + ((*(ushort *)(lVar6 + 0x102 + lVar13) ^ 0xffff) >> 5 & 1);
                      sVar23 = sVar23 + ((*(ushort *)(lVar6 + 0x11a + lVar13) ^ 0xffff) >> 5 & 1);
                      sVar25 = sVar25 + ((*(ushort *)(lVar6 + 0x132 + lVar13) ^ 0xffff) >> 5 & 1);
                      sVar26 = sVar26 + ((*(ushort *)(lVar6 + 0x14a + lVar13) ^ 0xffff) >> 5 & 1);
                      sVar27 = sVar27 + ((*(ushort *)(lVar6 + 0x162 + lVar13) ^ 0xffff) >> 5 & 1);
                      sVar28 = sVar28 + ((*(ushort *)(lVar6 + 0x17a + lVar13) ^ 0xffff) >> 5 & 1);
                      lVar13 = lVar13 + 0x180;
                    } while ((ulonglong)((short)uVar2 * 8 & 0x3ff80) * 3 != lVar13);
                    uVar19 = sVar28 + sVar36 + sVar23 + sVar32 + sVar26 + sVar34 + sVar22 + sVar30 +
                             sVar27 + sVar35 + sVar24 + sVar31 + sVar25 + sVar33 + sVar21 + sVar29;
                    if ((uVar14 & 0x7ff0) == uVar14) goto LAB_1400aa7fe;
                    uVar17 = uVar16;
                    if ((uVar15 & 0xc) == 0) goto LAB_1400aa7cc;
                  }
                  uVar16 = (ulonglong)(uVar14 & 0x7ffc);
                  sVar21 = 0;
                  sVar22 = 0;
                  sVar24 = 0;
                  puVar20 = (ushort *)(lVar6 + uVar17 * 0x18 + 0x5a);
                  lVar13 = uVar17 - uVar16;
                  do {
                    uVar19 = uVar19 + ((puVar20[-0x24] ^ 0xffff) >> 5 & 1);
                    sVar21 = sVar21 + ((puVar20[-0x18] ^ 0xffff) >> 5 & 1);
                    sVar22 = sVar22 + ((puVar20[-0xc] ^ 0xffff) >> 5 & 1);
                    sVar24 = sVar24 + ((*puVar20 ^ 0xffff) >> 5 & 1);
                    puVar20 = puVar20 + 0x30;
                    lVar13 = lVar13 + 4;
                  } while (lVar13 != 0);
                  uVar19 = sVar24 + sVar21 + sVar22 + uVar19;
                  if ((uVar14 & 0x7ffc) == uVar14) goto LAB_1400aa7fe;
                }
LAB_1400aa7cc:
                lVar13 = uVar15 - uVar16;
                pbVar18 = (byte *)(lVar6 + uVar16 * 0x18 + 0x12);
                do {
                  uVar19 = uVar19 + ((*pbVar18 & 0x20) == 0);
                  pbVar18 = pbVar18 + 0x18;
                  lVar13 = lVar13 + -1;
                } while (lVar13 != 0);
              }
LAB_1400aa7fe:
              if ((*(byte *)(lVar6 + 0x12 + uVar15 * 0x18) & 0x20) != 0) {
                uVar19 = (uVar2 - uVar19) + *(short *)(lVar8 + 0x38);
              }
LAB_1400aa518:
              uVar12 = uVar12 + 1;
              *(int *)(*pauVar10 + (longlong)(short)uVar19 * 4 + 4) = (int)uVar12;
              if (uVar12 == uVar11) goto LAB_1400aa816;
            }
            uVar19 = uVar2;
            if (-1 < (short)uVar2) goto LAB_1400aa518;
            uVar12 = uVar12 + 1;
          } while (uVar12 != uVar11);
        }
LAB_1400aa816:
        lVar8 = *plVar4;
        if (*(char *)(lVar8 + 99) == '\0') {
          lVar8 = plVar4[0x12] + (longlong)(int)plVar4[0x13] * 0x18;
          if (*(char *)(plVar4[0x12] + -0x17 + (longlong)(int)plVar4[0x13] * 0x18) != '\0') {
            FUN_1400537b0(plVar4,lVar8 + -0x18,(longlong *)pauVar10,0xfffffff1);
            return;
          }
          *(undefined1 (**) [16])(lVar8 + -8) = pauVar10;
          *(undefined1 *)(lVar8 + -0x17) = 0xf1;
        }
        else {
          if (*(longlong *)(lVar8 + 0x300) != 0) {
            FUN_14001cf80(lVar8,(ulonglong)pauVar10);
            return;
          }
          if (*(undefined1 (**) [16])(lVar8 + 0x1f0) <= pauVar10) {
LAB_1400aa8be:
            if (DAT_14011ca28 != 0) {
              iVar7 = (*DAT_14011ca60)(pauVar10);
              DAT_14011e7a0 = DAT_14011e7a0 - iVar7;
              DAT_14011e7e8 = DAT_14011e7e8 + -1;
            }
                    /* WARNING: Could not recover jumptable at 0x0001400aa902. Too many branches */
                    /* WARNING: Treating indirect jump as call */
            (*DAT_14011ca50)(pauVar10);
            return;
          }
          if (pauVar10 < *(undefined1 (**) [16])(lVar8 + 0x1e0)) {
            if (pauVar10 < *(undefined1 (**) [16])(lVar8 + 0x1e8)) goto LAB_1400aa8be;
            *(undefined8 *)*pauVar10 = *(undefined8 *)(lVar8 + 0x1c8);
            *(undefined1 (**) [16])(lVar8 + 0x1c8) = pauVar10;
          }
          else {
            *(undefined8 *)*pauVar10 = *(undefined8 *)(lVar8 + 0x1d8);
            *(undefined1 (**) [16])(lVar8 + 0x1d8) = pauVar10;
          }
        }
      }
    }
  }
  return;
}

