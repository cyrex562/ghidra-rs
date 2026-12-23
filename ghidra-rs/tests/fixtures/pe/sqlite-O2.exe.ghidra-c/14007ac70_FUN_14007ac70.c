
void FUN_14007ac70(longlong *param_1,longlong param_2,int param_3,uint param_4,int param_5)

{
  ushort uVar1;
  int *piVar2;
  longlong *plVar3;
  ulonglong uVar4;
  longlong lVar5;
  undefined1 uVar6;
  longlong lVar7;
  short sVar8;
  ushort *puVar9;
  int iVar10;
  uint uVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  ulonglong uVar14;
  byte *pbVar15;
  short sVar16;
  short sVar17;
  short sVar18;
  short sVar19;
  short sVar20;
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
  longlong *local_60 [7];
  
  uVar4 = (ulonglong)param_4;
  if (param_2 == 0) {
    iVar10 = (int)param_1[0x13];
    lVar5 = (longlong)iVar10;
    if (iVar10 < *(int *)((longlong)param_1 + 0x9c)) {
      *(int *)(param_1 + 0x13) = iVar10 + 1;
      lVar7 = param_1[0x12];
      *(undefined4 *)(lVar7 + lVar5 * 0x18) = 0x5c;
      *(int *)(lVar7 + 4 + lVar5 * 0x18) = param_3;
      *(uint *)(lVar7 + 8 + lVar5 * 0x18) = param_4;
      *(int *)(lVar7 + 0xc + lVar5 * 0x18) = param_5;
      *(undefined8 *)(lVar7 + 0x10 + lVar5 * 0x18) = 0;
      return;
    }
    FUN_1400535b0((longlong)param_1,0x5c,param_3,param_4,param_5);
    return;
  }
  if (((int)param_4 < 0) || (param_4 == (int)*(short *)(param_2 + 0x34))) {
    iVar10 = (int)param_1[0x13];
    lVar5 = (longlong)iVar10;
    if (iVar10 < *(int *)((longlong)param_1 + 0x9c)) {
      *(int *)(param_1 + 0x13) = iVar10 + 1;
      lVar7 = param_1[0x12];
      *(undefined4 *)(lVar7 + lVar5 * 0x18) = 0x85;
      *(int *)(lVar7 + 4 + lVar5 * 0x18) = param_3;
      *(int *)(lVar7 + 8 + lVar5 * 0x18) = param_5;
      *(undefined4 *)(lVar7 + 0xc + lVar5 * 0x18) = 0;
      *(undefined8 *)(lVar7 + 0x10 + lVar5 * 0x18) = 0;
      return;
    }
    uVar6 = 0x85;
    iVar10 = param_5;
    goto LAB_14007ad50;
  }
  uVar6 = 0xac;
  if (*(char *)(param_2 + 0x3f) != '\x01') {
    lVar5 = *(longlong *)(param_2 + 8);
    uVar1 = *(ushort *)(lVar5 + 0x12 + uVar4 * 0x18);
    if ((uVar1 & 0x20) != 0) {
      lVar5 = lVar5 + uVar4 * 0x18;
      plVar3 = (longlong *)param_1[3];
      if ((uVar1 & 0x100) == 0) {
        lVar7 = plVar3[8];
        *(ushort *)(lVar5 + 0x12) = uVar1 | 0x100;
        *(int *)(plVar3 + 8) = param_3 + 1;
        FUN_140077480(plVar3,param_2,lVar5,param_5);
        *(int *)(plVar3 + 8) = (int)lVar7;
        *(byte *)(lVar5 + 0x13) = *(byte *)(lVar5 + 0x13) & 0xfe;
        return;
      }
      FUN_1400117e0(plVar3);
      return;
    }
    sVar8 = (short)param_4;
    if ((char)*(uint *)(param_2 + 0x30) < '\0') {
      for (lVar5 = *(longlong *)(param_2 + 0x10); lVar5 != 0; lVar5 = *(longlong *)(lVar5 + 0x28)) {
        if ((*(uint *)(lVar5 + 100) & 3) == 2) goto LAB_14007afe8;
      }
      lVar5 = 0;
LAB_14007afe8:
      uVar6 = 0x5c;
      param_4 = 0xffffffff;
      if ((ulonglong)*(ushort *)(lVar5 + 0x60) != 0) {
        uVar12 = 0;
        do {
          if (*(short *)(*(longlong *)(lVar5 + 8) + uVar12 * 2) == sVar8) {
            param_4 = (uint)(short)uVar12;
            break;
          }
          uVar12 = uVar12 + 1;
        } while (*(ushort *)(lVar5 + 0x60) != uVar12);
      }
    }
    else {
      if (sVar8 < 0 || (*(uint *)(param_2 + 0x30) & 0x20) == 0) {
        uVar12 = uVar4;
      }
      else {
        uVar11 = param_4 & 0x7fff;
        if (sVar8 == 0) {
          uVar12 = 0;
        }
        else {
          if (uVar11 < 4) {
            uVar13 = 0;
            uVar12 = 0;
          }
          else {
            if (uVar11 < 0x10) {
              sVar16 = 0;
              uVar14 = 0;
            }
            else {
              uVar13 = (ulonglong)(param_4 & 0x7ff0);
              sVar16 = 0;
              sVar17 = 0;
              sVar18 = 0;
              sVar19 = 0;
              sVar20 = 0;
              sVar21 = 0;
              sVar22 = 0;
              sVar23 = 0;
              lVar7 = 0;
              sVar24 = 0;
              sVar25 = 0;
              sVar26 = 0;
              sVar27 = 0;
              sVar28 = 0;
              sVar29 = 0;
              sVar30 = 0;
              sVar31 = 0;
              do {
                sVar24 = sVar24 + ((*(ushort *)(lVar5 + 0x12 + lVar7) ^ 0xffff) >> 5 & 1);
                sVar25 = sVar25 + ((*(ushort *)(lVar5 + 0x2a + lVar7) ^ 0xffff) >> 5 & 1);
                sVar26 = sVar26 + ((*(ushort *)(lVar5 + 0x42 + lVar7) ^ 0xffff) >> 5 & 1);
                sVar27 = sVar27 + ((*(ushort *)(lVar5 + 0x5a + lVar7) ^ 0xffff) >> 5 & 1);
                sVar28 = sVar28 + ((*(ushort *)(lVar5 + 0x72 + lVar7) ^ 0xffff) >> 5 & 1);
                sVar29 = sVar29 + ((*(ushort *)(lVar5 + 0x8a + lVar7) ^ 0xffff) >> 5 & 1);
                sVar30 = sVar30 + ((*(ushort *)(lVar5 + 0xa2 + lVar7) ^ 0xffff) >> 5 & 1);
                sVar31 = sVar31 + ((*(ushort *)(lVar5 + 0xba + lVar7) ^ 0xffff) >> 5 & 1);
                sVar16 = sVar16 + ((*(ushort *)(lVar5 + 0xd2 + lVar7) ^ 0xffff) >> 5 & 1);
                sVar17 = sVar17 + ((*(ushort *)(lVar5 + 0xea + lVar7) ^ 0xffff) >> 5 & 1);
                sVar18 = sVar18 + ((*(ushort *)(lVar5 + 0x102 + lVar7) ^ 0xffff) >> 5 & 1);
                sVar19 = sVar19 + ((*(ushort *)(lVar5 + 0x11a + lVar7) ^ 0xffff) >> 5 & 1);
                sVar20 = sVar20 + ((*(ushort *)(lVar5 + 0x132 + lVar7) ^ 0xffff) >> 5 & 1);
                sVar21 = sVar21 + ((*(ushort *)(lVar5 + 0x14a + lVar7) ^ 0xffff) >> 5 & 1);
                sVar22 = sVar22 + ((*(ushort *)(lVar5 + 0x162 + lVar7) ^ 0xffff) >> 5 & 1);
                sVar23 = sVar23 + ((*(ushort *)(lVar5 + 0x17a + lVar7) ^ 0xffff) >> 5 & 1);
                lVar7 = lVar7 + 0x180;
              } while ((ulonglong)(uVar11 * 8 & 0xffffff80) * 3 != lVar7);
              sVar17 = sVar23 + sVar31 + sVar19 + sVar27 + sVar21 + sVar29 + sVar17 + sVar25;
              sVar16 = sVar17 + sVar22 + sVar30 + sVar18 + sVar26 +
                                sVar20 + sVar28 + sVar16 + sVar24;
              uVar12 = (ulonglong)CONCAT22(sVar17,sVar16);
              if ((param_4 & 0x7ff0) == uVar11) goto LAB_14007b2fb;
              uVar14 = uVar13;
              if ((param_4 & 0xc) == 0) goto LAB_14007b2cf;
            }
            uVar13 = (ulonglong)(param_4 & 0x7ffc);
            sVar17 = 0;
            sVar18 = 0;
            sVar19 = 0;
            puVar9 = (ushort *)(lVar5 + uVar14 * 0x18 + 0x5a);
            lVar7 = uVar14 - uVar13;
            do {
              sVar16 = sVar16 + ((puVar9[-0x24] ^ 0xffff) >> 5 & 1);
              sVar17 = sVar17 + ((puVar9[-0x18] ^ 0xffff) >> 5 & 1);
              sVar18 = sVar18 + ((puVar9[-0xc] ^ 0xffff) >> 5 & 1);
              sVar19 = sVar19 + ((*puVar9 ^ 0xffff) >> 5 & 1);
              puVar9 = puVar9 + 0x30;
              lVar7 = lVar7 + 4;
            } while (lVar7 != 0);
            uVar12 = (ulonglong)CONCAT22(sVar19 + sVar17,sVar19 + sVar17 + sVar18 + sVar16);
            if ((param_4 & 0x7ffc) == uVar11) goto LAB_14007b2fb;
          }
LAB_14007b2cf:
          lVar7 = uVar11 - uVar13;
          pbVar15 = (byte *)(lVar5 + uVar13 * 0x18 + 0x12);
          do {
            uVar12 = (ulonglong)(ushort)((short)uVar12 + (ushort)((*pbVar15 & 0x20) == 0));
            pbVar15 = pbVar15 + 0x18;
            lVar7 = lVar7 + -1;
          } while (lVar7 != 0);
        }
LAB_14007b2fb:
        if ((*(byte *)(lVar5 + 0x12 + (ulonglong)uVar11 * 0x18) & 0x20) != 0) {
          uVar12 = (ulonglong)(ushort)((sVar8 - (short)uVar12) + *(short *)(param_2 + 0x38));
        }
      }
      param_4 = (uint)(short)uVar12;
      uVar6 = 0x5c;
    }
  }
  iVar10 = (int)param_1[0x13];
  lVar5 = (longlong)iVar10;
  if (iVar10 < *(int *)((longlong)param_1 + 0x9c)) {
    *(int *)(param_1 + 0x13) = iVar10 + 1;
    lVar7 = param_1[0x12];
    *(undefined1 *)(lVar7 + lVar5 * 0x18) = uVar6;
    *(undefined2 *)(lVar7 + 2 + lVar5 * 0x18) = 0;
    *(int *)(lVar7 + 4 + lVar5 * 0x18) = param_3;
    *(uint *)(lVar7 + 8 + lVar5 * 0x18) = param_4;
    *(int *)(lVar7 + 0xc + lVar5 * 0x18) = param_5;
    *(undefined8 *)(lVar7 + 0x10 + lVar5 * 0x18) = 0;
    *(undefined1 *)(lVar7 + 1 + lVar5 * 0x18) = 0;
  }
  else {
    FUN_1400535b0((longlong)param_1,uVar6,param_3,param_4,param_5);
  }
  if ((*(char *)(param_2 + 0x3f) != '\x02') &&
     (local_60[0] = (longlong *)0x0, *(char *)(param_2 + 0x3f) == '\0')) {
    uVar1 = *(ushort *)(*(longlong *)(param_2 + 8) + 0x10 + uVar4 * 0x18);
    if (((uVar1 != 0) &&
        (((piVar2 = *(int **)(param_2 + 0x50), piVar2 != (int *)0x0 && ((int)(uint)uVar1 <= *piVar2)
          ) && (*(byte **)(piVar2 + (ulonglong)uVar1 * 8 + -6) != (byte *)0x0)))) &&
       (FUN_14007b360(*param_1,*(byte **)(piVar2 + (ulonglong)uVar1 * 8 + -6),
                      (ulonglong)*(byte *)(*param_1 + 0x60),
                      (uint)*(byte *)(*(longlong *)(param_2 + 8) + uVar4 * 0x18 + 0xc),local_60),
       local_60[0] != (longlong *)0x0)) {
      lVar5 = *param_1;
      if (*(char *)(lVar5 + 99) == '\0') {
        lVar5 = param_1[0x12];
        lVar7 = param_1[0x13];
        *(undefined1 *)(lVar5 + -0x17 + (longlong)(int)lVar7 * 0x18) = 0xf5;
        *(longlong **)(lVar5 + -8 + (longlong)(int)lVar7 * 0x18) = local_60[0];
      }
      else if (*(longlong *)(lVar5 + 0x300) == 0) {
        FUN_14000d600(local_60[0]);
      }
      else {
        FUN_14002ffa0(lVar5,local_60[0]);
      }
    }
  }
  if (*(char *)(*(longlong *)(param_2 + 8) + 0xc + uVar4 * 0x18) != 'E') {
    return;
  }
  if (*(char *)(param_2 + 0x3f) == '\x01') {
    return;
  }
  iVar10 = (int)param_1[0x13];
  lVar5 = (longlong)iVar10;
  if (iVar10 < *(int *)((longlong)param_1 + 0x9c)) {
    *(int *)(param_1 + 0x13) = iVar10 + 1;
    lVar7 = param_1[0x12];
    *(undefined4 *)(lVar7 + lVar5 * 0x18) = 0x55;
    *(int *)(lVar7 + 4 + lVar5 * 0x18) = param_5;
    *(undefined1 (*) [16])(lVar7 + 8 + lVar5 * 0x18) = (undefined1  [16])0x0;
    return;
  }
  uVar6 = 0x55;
  iVar10 = 0;
  param_3 = param_5;
LAB_14007ad50:
  FUN_1400535b0((longlong)param_1,uVar6,param_3,iVar10,0);
  return;
}

