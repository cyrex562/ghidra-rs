
ulonglong FUN_1400a7690(longlong *param_1,ulonglong *param_2,byte *param_3,byte *param_4)

{
  ulonglong *puVar1;
  ulonglong uVar2;
  longlong lVar3;
  longlong *plVar4;
  byte bVar5;
  short sVar6;
  int iVar7;
  int iVar8;
  longlong *plVar9;
  byte *pbVar10;
  undefined8 uVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  ulonglong uVar14;
  short sVar15;
  ushort uVar16;
  uint uVar17;
  uint uVar18;
  uint uVar19;
  byte *pbVar20;
  ushort uVar21;
  int iVar22;
  ulonglong *puVar23;
  ulonglong *puVar24;
  ushort uVar25;
  byte *pbVar26;
  short sVar27;
  short sVar28;
  int iVar29;
  bool bVar30;
  byte *local_170;
  byte *local_168;
  undefined1 local_160 [16];
  undefined1 local_150;
  undefined2 local_14f;
  uint local_14c;
  undefined4 local_148;
  uint local_144;
  undefined2 local_118;
  ulonglong local_100;
  ulonglong local_f8;
  ulonglong *local_f0;
  int local_e4;
  uint local_e0;
  int local_dc;
  int local_d8;
  int local_d4;
  int local_d0;
  int local_cc;
  byte *local_c8;
  ulonglong local_c0;
  longlong *local_b8;
  ulonglong *local_b0;
  byte *local_a8;
  undefined4 local_9c;
  longlong *local_98;
  ushort local_8e;
  uint local_8c;
  longlong *local_88;
  ulonglong *local_80;
  ulonglong local_78;
  ushort local_6a;
  
  local_f0 = *(ulonglong **)*param_1;
  local_b0 = (ulonglong *)*local_f0;
  if (*(char *)((longlong)local_b0 + 99) != '\0') {
    return 7;
  }
  puVar1 = (ulonglong *)param_1[3];
  local_8c = (uint)puVar1[5];
  uVar17 = 0x18;
  if ((local_8c & 0x20) == 0) {
    uVar17 = 0x1bf;
  }
  local_14c = uVar17 & 0xffffff83;
  if ((param_3[100] & 4) == 0) {
    local_14c = uVar17;
  }
  local_8e = *(ushort *)((longlong)puVar1 + 0x2e);
  local_6a = *(ushort *)((longlong)puVar1 + 0x2c);
  local_100 = *puVar1;
  uVar2 = *(ulonglong *)((longlong)puVar1 + 0x16);
  local_78 = uVar2 >> 0x10 & 0xffff;
  pbVar26 = (byte *)param_1[1];
  local_144 = *(uint *)((longlong)param_2 + 0x44);
  puVar23 = (ulonglong *)(ulonglong)local_144;
  local_160 = (undefined1  [16])0x0;
  local_150 = 0;
  local_148 = 0;
  local_14f = 0x101;
  sVar28 = *(short *)(*(longlong *)(param_3 + 8) + local_78 * 2);
  local_170 = pbVar26;
  local_168 = pbVar26;
  local_b8 = param_1;
  local_a8 = param_4;
  if ((longlong)sVar28 == -2) {
    local_160._8_8_ =
         *(undefined8 *)(*(longlong *)(param_3 + 0x50) + 8 + (ulonglong)(uint)((int)local_78 << 5));
    local_160._0_8_ = *(undefined8 *)(*(longlong *)(param_3 + 0x40) + local_78 * 8);
    local_118 = 0xfffe;
    plVar9 = (longlong *)FUN_1400a4810(&local_170,puVar23,pbVar26,(ulonglong)param_4);
  }
  else {
    puVar23 = *(ulonglong **)(param_3 + 0x18);
    pbVar26 = (byte *)CONCAT62((int6)((ulonglong)pbVar26 >> 0x10),0xffff);
    if (sVar28 != *(short *)((longlong)puVar23 + 0x34)) {
      if (-1 < sVar28) {
        local_150 = *(undefined1 *)(puVar23[1] + 0xc + (longlong)sVar28 * 0x18);
        puVar23 = *(ulonglong **)(*(longlong *)(param_3 + 0x40) + local_78 * 8);
        local_160._8_8_ = 0;
        local_160._0_8_ = puVar23;
      }
      pbVar26 = (byte *)(ulonglong)(uint)(int)sVar28;
    }
    local_118 = SUB82(pbVar26,0);
    plVar9 = FUN_1400a44d0(&local_170,puVar23,pbVar26,(ulonglong)param_4);
  }
  *(undefined2 *)((longlong)puVar1 + 0x12) = 0;
  local_c8 = (byte *)(longlong)(short)**(ushort **)(param_3 + 0x10);
  uVar13 = 0;
  iVar29 = 0;
  if (10 < (longlong)local_c8) {
    uVar14 = 0x28;
    pbVar10 = local_c8;
    if (0xff < **(ushort **)(param_3 + 0x10)) {
      uVar14 = 0x28;
      pbVar20 = local_c8;
      do {
        uVar14 = (ulonglong)((int)uVar14 + 0x28);
        pbVar10 = (byte *)((ulonglong)pbVar20 >> 4);
        bVar30 = (byte *)0xfff < pbVar20;
        pbVar20 = pbVar10;
      } while (bVar30);
    }
    if ((byte *)0xf < pbVar10) {
      pbVar20 = pbVar10;
      do {
        uVar14 = (ulonglong)((int)uVar14 + 10);
        pbVar10 = (byte *)((ulonglong)pbVar20 >> 1);
        bVar30 = (byte *)0x1f < pbVar20;
        pbVar20 = pbVar10;
      } while (bVar30);
    }
    iVar29 = (int)CONCAT62((int6)(uVar14 >> 0x10),
                           (short)uVar14 +
                           *(short *)(&DAT_1400ff670 + (ulonglong)((uint)pbVar10 & 7) * 2)) + -0x2b;
  }
  local_f8 = (ulonglong)local_6a;
  uVar14 = local_78;
  local_80 = param_2;
  if (plVar9 == (longlong *)0x0) {
LAB_1400a8180:
    puVar23 = local_80;
    pbVar26 = local_a8;
    plVar9 = local_b8;
    *puVar1 = local_100;
    *(ushort *)((longlong)puVar1 + 0x2e) = local_8e;
    *(uint *)(puVar1 + 5) = local_8c;
    *(ulonglong *)((longlong)puVar1 + 0x16) = uVar2;
    *(ushort *)((longlong)puVar1 + 0x2c) = local_6a;
    if ((ushort)uVar14 != local_8e) {
      return uVar13;
    }
    uVar17 = (int)uVar14 + 1;
    if (*(ushort *)(param_3 + 0x5e) <= uVar17) {
      return uVar13;
    }
    if ((ushort)uVar14 != local_6a) {
      return uVar13;
    }
    if ((*(uint *)(param_3 + 100) & 0xc0) != 0x80) {
      return uVar13;
    }
    if ((*(byte *)((longlong)local_b0 + 0x5d) & 0x40) != 0) {
      return uVar13;
    }
    if (*(short *)(*(longlong *)(param_3 + 0x10) + (ulonglong)uVar17 * 2) < 0x2a) {
      return uVar13;
    }
    uVar14 = FUN_1400a63d0((longlong)local_b0,(longlong)puVar1,(int)local_f8 + 1);
    uVar13 = local_78;
    if ((int)uVar14 == 0) {
      *(short *)(puVar1 + 3) = (short)puVar1[3] + 1;
      uVar16 = *(ushort *)((longlong)puVar1 + 0x2c);
      *(uint *)((longlong)puVar1 + 0x2c) =
           CONCAT22((short)((uint)*(undefined4 *)((longlong)puVar1 + 0x2c) >> 0x10) + 1,
                    (short)*(undefined4 *)((longlong)puVar1 + 0x2c) + 1);
      *(undefined8 *)(puVar1[7] + (ulonglong)uVar16 * 8) = 0;
      *(byte *)((longlong)puVar1 + 0x29) = *(byte *)((longlong)puVar1 + 0x29) | 0x80;
      uVar16 = *(short *)(*(longlong *)(param_3 + 0x10) + local_78 * 2) -
               *(short *)(*(longlong *)(param_3 + 0x10) + (ulonglong)uVar17 * 2);
      *(short *)((longlong)puVar1 + 0x16) = *(short *)((longlong)puVar1 + 0x16) - uVar16;
      FUN_1400a7690(plVar9,puVar23,param_3,(byte *)(ulonglong)((uint)uVar16 + (int)pbVar26 + 5));
      *(short *)((longlong)puVar1 + 0x16) = (short)uVar2;
      *(short *)(puVar1 + 3) = (short)uVar13;
      *(short *)((longlong)puVar1 + 0x2e) = (short)uVar13;
      *(uint *)(puVar1 + 5) = local_8c;
      return 0;
    }
    return uVar14 & 0xffffffff;
  }
  local_e4 = local_6a + 1;
  sVar28 = (short)iVar29;
  uVar17 = (uint)sVar28;
  local_c0 = (ulonglong)uVar17;
  local_dc = uVar17 - 0x31;
  local_d4 = uVar17 - 0x1f;
  local_d0 = iVar29 + 1;
  local_d8 = uVar17 + 0x31;
  local_cc = uVar17 + 0x1f;
  local_e0 = (uint)(ushort)(uVar2 >> 0x30);
  local_98 = (longlong *)0x0;
  local_88 = (longlong *)0x0;
  local_9c = (int)uVar2;
LAB_1400a7920:
  uVar16 = *(ushort *)((longlong)plVar9 + 0x14);
  if ((uVar16 == 0x100) || ((*(byte *)((longlong)plVar9 + 0x12) & 0x80) != 0)) {
    sVar15 = *(short *)(*(longlong *)(param_3 + 8) + uVar14 * 2);
    if ((longlong)sVar15 < 0) {
      if (sVar15 == -1) goto LAB_1400a7956;
      goto LAB_1400a7966;
    }
    if ((*(byte *)(*(longlong *)(*(longlong *)(param_3 + 0x18) + 8) + 8 + (longlong)sVar15 * 0x18) &
        0xf) == 0) goto LAB_1400a7966;
LAB_1400a7956:
    uVar13 = 0;
  }
  else {
LAB_1400a7966:
    uVar13 = 0;
    if ((plVar9[5] & puVar1[1]) == 0) {
      if (uVar16 == 0x10) {
        if ((*(ushort *)((longlong)plVar9 + 0x12) & 0x100) != 0) goto LAB_1400a8060;
      }
      if ((*(byte *)((longlong)local_80 + 0x3c) & 8) != 0) {
        puVar23 = local_b0;
        if ((*(byte *)(*plVar9 + 4) & 1) == 0) goto LAB_1400a8060;
      }
      uVar17 = (uint)uVar14;
      if ((param_3[0x62] == 0) || (bVar5 = 2, *(ushort *)(param_3 + 0x5e) - 1 != uVar17)) {
        bVar5 = 1;
      }
      *(byte *)(local_b8 + 5) = *(byte *)(local_b8 + 5) | bVar5;
      *(uint *)(puVar1 + 5) = local_8c;
      *(int *)(puVar1 + 3) = (int)(uVar2 >> 0x10);
      *(short *)((longlong)puVar1 + 0x1c) = (short)local_e0;
      *(ushort *)((longlong)puVar1 + 0x2c) = local_6a;
      uVar11 = FUN_1400a63d0((longlong)local_b0,(longlong)puVar1,local_e4);
      uVar13 = 0;
      if ((int)uVar11 != 0) goto LAB_1400a8180;
      uVar12 = puVar1[7];
      uVar25 = *(ushort *)((longlong)puVar1 + 0x2c);
      uVar21 = uVar25 + 1;
      *(ushort *)((longlong)puVar1 + 0x2c) = uVar21;
      *(longlong **)(uVar12 + (ulonglong)uVar25 * 8) = plVar9;
      pbVar26 = (byte *)(~puVar1[1] & (plVar9[5] | local_100));
      *puVar1 = (ulonglong)pbVar26;
      if ((uVar16 & 1) == 0) {
        if ((uVar16 & 0x82) != 0) {
          sVar15 = *(short *)(*(longlong *)(param_3 + 8) + uVar14 * 2);
          uVar13 = puVar1[5];
          uVar18 = (uint)uVar13 | 1;
          *(uint *)(puVar1 + 5) = uVar18;
          uVar19 = 0x1001;
          if (sVar15 == -1) {
LAB_1400a7bc5:
            uVar18 = (uint)uVar13 | uVar19;
            *(uint *)(puVar1 + 5) = uVar18;
          }
          else if ((((short)local_a8 == 0) && (-1 < sVar15)) &&
                  (*(ushort *)(param_3 + 0x5e) - 1 == uVar17)) {
            if (((param_3[100] & 8) == 0) &&
               (((*(ushort *)(param_3 + 0x5e) != 1 || (uVar16 != 2)) || (param_3[0x62] == 0)))) {
              uVar19 = 0x10001;
            }
            goto LAB_1400a7bc5;
          }
          uVar17 = 0;
          uVar19 = uVar18;
          if (local_14f._1_1_ < 2) goto joined_r0x0001400a815e;
          uVar19 = uVar18 | 0x200000;
          *(uint *)(puVar1 + 5) = uVar19;
joined_r0x0001400a7d48:
          uVar17 = 0;
          if ((uVar18 & 2) != 0) goto LAB_1400a7d4e;
          goto LAB_1400a7efb;
        }
        if ((uVar16 & 0x100) != 0) {
          uVar13 = puVar1[5];
          uVar19 = (uint)uVar13 | 8;
          *(uint *)(puVar1 + 5) = uVar19;
          uVar17 = 0;
          uVar18 = (uint)uVar13;
          goto joined_r0x0001400a815e;
        }
        if ((uVar16 & 0x24) != 0) {
          *(uint *)(puVar1 + 5) = (uint)puVar1[5] | 0x22;
          uVar12 = FUN_1400a8340(local_f0,*(int *)((longlong)local_80 + 0x44),(longlong)param_3,
                                 uVar17,plVar9);
          *(short *)((longlong)puVar1 + 0x1a) = (short)uVar12;
          if ((*(byte *)((longlong)plVar9 + 0x13) & 1) == 0) {
            uVar19 = (uint)puVar1[5];
            local_98 = (longlong *)0x0;
            local_88 = plVar9;
            uVar18 = uVar19;
            goto joined_r0x0001400a7d48;
          }
          uVar11 = FUN_1400a63d0((longlong)local_b0,(longlong)puVar1,
                                 *(ushort *)((longlong)puVar1 + 0x2c) + 1);
          if ((int)uVar11 != 0) goto LAB_1400a8180;
          local_98 = plVar9 + 7;
          uVar25 = *(ushort *)((longlong)puVar1 + 0x2c);
          *(ushort *)((longlong)puVar1 + 0x2c) = uVar25 + 1;
          *(longlong **)(puVar1[7] + (ulonglong)uVar25 * 8) = local_98;
          uVar13 = puVar1[5];
          uVar19 = (uint)uVar13 | 0x10;
          *(uint *)(puVar1 + 5) = uVar19;
          *(undefined2 *)((longlong)puVar1 + 0x1c) = 1;
          local_88 = plVar9;
          uVar18 = (uint)uVar13;
          goto joined_r0x0001400a7d48;
        }
        *(uint *)(puVar1 + 5) = (uint)puVar1[5] | 0x12;
        uVar13 = FUN_1400a8340(local_f0,*(int *)((longlong)local_80 + 0x44),(longlong)param_3,uVar17
                               ,plVar9);
        *(short *)((longlong)puVar1 + 0x1c) = (short)uVar13;
        uVar19 = (uint)puVar1[5];
        local_98 = plVar9;
        if ((uVar19 & 0x20) != 0) {
          local_88 = *(longlong **)
                      ((puVar1[7] - 0x10) + (ulonglong)*(ushort *)((longlong)puVar1 + 0x2c) * 8);
          uVar17 = 0;
          uVar18 = uVar19;
          goto joined_r0x0001400a815e;
        }
        if ((uVar19 & 2) == 0) {
          local_88 = (longlong *)0x0;
          uVar17 = 0;
          goto LAB_1400a7efb;
        }
        uVar16 = *(ushort *)((longlong)puVar1 + 0x16);
        local_88 = (longlong *)0x0;
        uVar17 = 0;
        uVar25 = uVar16;
LAB_1400a7d81:
        local_98 = plVar9;
        if ((short)plVar9[2] < 1) {
          uVar21 = (short)plVar9[2] + uVar25;
        }
        else {
          uVar21 = uVar25 - 0x14;
          if ((*(byte *)((longlong)plVar9 + 0x12) & 0x80) != 0) {
            uVar21 = uVar25;
          }
        }
joined_r0x0001400a7da4:
        if (((local_88 != (longlong *)0x0) && (local_98 != (longlong *)0x0)) &&
           (0 < (short)local_88[2])) {
          uVar25 = uVar21 - 0x14;
          if ((short)local_98[2] < 1) {
            uVar25 = uVar21;
          }
          uVar21 = uVar25;
        }
        uVar18 = (-1 - (uint)(local_98 != (longlong *)0x0)) + (uint)(local_88 == (longlong *)0x0) +
                 (int)(short)uVar16;
        uVar16 = 10;
        if (10 < (short)uVar21) {
          uVar16 = uVar21;
        }
        if ((int)(uint)uVar16 <= (int)uVar18) {
          uVar18 = (uint)uVar16;
        }
LAB_1400a7f5a:
        puVar24 = local_80;
        plVar9 = local_b8;
        sVar27 = (short)uVar18;
        param_4 = (byte *)(ulonglong)(uint)(int)*(short *)(local_80[4] + 0x3c);
        iVar7 = (*(short *)(param_3 + 0x5c) * 0xf) / (int)*(short *)(local_80[4] + 0x3c) +
                (uVar18 & 0xffff);
        iVar8 = iVar7 + 1;
        sVar15 = (short)iVar8;
        iVar22 = (int)sVar15;
        if (sVar28 < sVar15) {
          if (local_d8 < iVar22) goto LAB_1400a7fc9;
          if (iVar22 <= local_cc) {
            sVar15 = (ushort)(byte)(&DAT_140105ab0)[iVar22 - (int)local_c0] + sVar15;
            goto joined_r0x0001400a7fcf;
          }
          sVar6 = (short)iVar7 + 2;
          sVar15 = sVar6;
          if ((uVar19 & 0x140) == 0) goto LAB_1400a80c8;
        }
        else {
          iVar8 = iVar29;
          if ((local_dc <= iVar22) && (iVar8 = local_d0, local_d4 <= iVar22)) {
            iVar8 = (uint)(byte)(&DAT_140105ab0)[(int)local_c0 - iVar22] + iVar29;
          }
LAB_1400a7fc9:
          sVar15 = (short)iVar8;
joined_r0x0001400a7fcf:
          sVar6 = sVar15;
          if ((uVar19 & 0x140) == 0) {
LAB_1400a80c8:
            sVar15 = sVar27 + 0x10;
            iVar8 = (int)sVar6;
            iVar7 = (int)sVar15;
            if (sVar6 < sVar15) {
              if (iVar7 <= iVar8 + 0x31) {
                if (iVar8 + 0x1f < iVar7) {
                  sVar15 = sVar27 + 0x11;
                }
                else {
                  sVar15 = (ushort)(byte)(&DAT_140105ab0)[iVar7 - iVar8] + sVar15;
                }
              }
            }
            else {
              sVar15 = sVar6;
              if (iVar8 <= iVar7 + 0x31) {
                if (iVar7 + 0x1f < iVar8) {
                  sVar15 = sVar6 + 1;
                }
                else {
                  sVar15 = (ushort)(byte)(&DAT_140105ab0)[iVar8 - iVar7] + sVar6;
                }
              }
            }
          }
        }
        uVar17 = uVar17 + (int)local_a8;
        sVar6 = (short)uVar17;
        *(short *)((longlong)puVar1 + 0x14) = sVar15 + sVar6;
        *(short *)((longlong)puVar1 + 0x16) = sVar6 + sVar27;
        pbVar26 = local_c8;
        FUN_1400a7530(local_b8[1],puVar1,(short)local_c8);
        puVar23 = puVar1;
        uVar13 = FUN_1400a6b60(plVar9,puVar1);
        uVar13 = uVar13 & 0xffffffff;
        if ((puVar1[5] & 2) != 0) {
          sVar27 = (short)local_9c;
        }
        *(short *)((longlong)puVar1 + 0x16) = sVar27;
        if ((puVar1[5] & 0x10) == 0) {
          if (((ushort)puVar1[3] < *(ushort *)(param_3 + 0x60)) &&
             (((ushort)puVar1[3] < *(ushort *)(param_3 + 0x5e) ||
              ((*(uint *)(param_3 + 100) & 3) != 2)))) {
            param_4 = (byte *)(ulonglong)uVar17;
            pbVar26 = param_3;
            FUN_1400a7690(local_b8,puVar24,param_3,param_4);
            puVar23 = puVar24;
          }
        }
        *(short *)((longlong)puVar1 + 0x16) = (short)local_9c;
      }
      else {
        lVar3 = *plVar9;
        if ((*(byte *)(lVar3 + 5) & 8) == 0) {
          uVar17 = 0;
          if (*(uint **)(lVar3 + 0x20) != (uint *)0x0) {
            uVar19 = **(uint **)(lVar3 + 0x20);
            uVar13 = (ulonglong)(int)uVar19;
            if (uVar13 != 0) {
              if (uVar19 < 8) {
                if (uVar19 == 1) goto LAB_1400a7e46;
                sVar15 = 0x28;
                do {
                  sVar15 = sVar15 + -10;
                  bVar30 = uVar13 < 4;
                  uVar13 = uVar13 * 2;
                } while (bVar30);
              }
              else {
                sVar15 = 0x28;
                if (0xff < uVar19) {
                  sVar15 = 0x28;
                  uVar14 = uVar13;
                  do {
                    sVar15 = sVar15 + 0x28;
                    uVar13 = uVar14 >> 4;
                    bVar30 = 0xfff < uVar14;
                    uVar14 = uVar13;
                  } while (bVar30);
                }
                uVar14 = uVar13;
                if (0xf < uVar13) {
                  do {
                    sVar15 = sVar15 + 10;
                    uVar13 = uVar14 >> 1;
                    bVar30 = 0x1f < uVar14;
                    uVar14 = uVar13;
                  } while (bVar30);
                }
              }
              uVar17 = (int)(short)(sVar15 + *(short *)(&DAT_1400ff670 +
                                                       (ulonglong)((uint)uVar13 & 7) * 2) + -10);
            }
          }
        }
        else {
          uVar17 = 0x2e;
          if (1 < uVar21) {
            uVar19 = uVar21 - 1;
            if (uVar19 == 1) {
              uVar18 = 0x2e;
              uVar17 = 0x2e;
              pbVar26 = (byte *)0x0;
            }
            else {
              param_4 = (byte *)(ulonglong)(uVar19 & 0xfffffffe);
              uVar18 = 0x2e;
              uVar17 = 0x2e;
              pbVar26 = (byte *)0x0;
              do {
                plVar4 = *(longlong **)(uVar12 + (longlong)pbVar26 * 8);
                if ((plVar4 != (longlong *)0x0) && (*plVar4 == lVar3)) {
                  uVar18 = 0;
                  uVar17 = 0;
                }
                plVar4 = *(longlong **)(uVar12 + 8 + (longlong)pbVar26 * 8);
                if ((plVar4 != (longlong *)0x0) && (uVar18 = uVar17, *plVar4 == lVar3)) {
                  uVar17 = 0;
                  uVar18 = uVar17;
                }
                pbVar26 = pbVar26 + 2;
              } while (param_4 != pbVar26);
              if ((uVar19 & 1) == 0) goto LAB_1400a7e46;
            }
            plVar4 = *(longlong **)(uVar12 + (longlong)pbVar26 * 8);
            if ((plVar4 != (longlong *)0x0) && (uVar17 = uVar18, *plVar4 == lVar3)) {
              uVar17 = 0;
            }
          }
        }
LAB_1400a7e46:
        if (((param_3[100] & 0x80) == 0) || (sVar28 < 10)) {
LAB_1400a7ee9:
          uVar19 = (uint)puVar1[5] | 4;
          *(uint *)(puVar1 + 5) = uVar19;
          uVar18 = uVar19;
joined_r0x0001400a815e:
          if ((uVar18 & 2) != 0) {
LAB_1400a7d4e:
            uVar16 = *(ushort *)((longlong)puVar1 + 0x16);
            uVar25 = uVar16;
            if (local_88 != (longlong *)0x0) {
              if ((short)local_88[2] < 1) {
                uVar25 = (short)local_88[2] + uVar16;
              }
              else {
                uVar25 = uVar16 - 0x14;
                if ((*(byte *)((longlong)local_88 + 0x12) & 0x80) != 0) {
                  uVar25 = uVar16;
                }
              }
            }
            plVar9 = local_98;
            if (local_98 != (longlong *)0x0) goto LAB_1400a7d81;
            local_98 = (longlong *)0x0;
            uVar21 = uVar25;
            goto joined_r0x0001400a7da4;
          }
LAB_1400a7efb:
          uVar18 = (int)puVar1[3] + 1;
          *(short *)(puVar1 + 3) = (short)uVar18;
          if (((short)plVar9[2] < 1) && (-1 < *(short *)(*(longlong *)(param_3 + 8) + local_78 * 2))
             ) {
            uVar18 = (uint)(ushort)(((short)plVar9[2] - (short)uVar17) +
                                   *(short *)((longlong)puVar1 + 0x16));
          }
          else {
            uVar13 = (ulonglong)(uVar18 & 0xffff);
            uVar25 = (*(short *)(*(longlong *)(param_3 + 0x10) + uVar13 * 2) -
                     *(short *)(*(longlong *)(param_3 + 0x10) + -2 + uVar13 * 2)) +
                     *(short *)((longlong)puVar1 + 0x16);
            uVar18 = uVar25 + 10;
            if ((uVar16 & 0x100) == 0) {
              uVar18 = (uint)uVar25;
            }
          }
          goto LAB_1400a7f5a;
        }
        sVar15 = 0;
        if (10 < (int)uVar17) {
          uVar13 = (ulonglong)uVar17;
          sVar15 = 0x28;
          if (0xff < uVar17) {
            sVar15 = 0x28;
            uVar14 = uVar13;
            do {
              sVar15 = sVar15 + 0x28;
              uVar13 = uVar14 >> 4;
              bVar30 = 0xfff < uVar14;
              uVar14 = uVar13;
            } while (bVar30);
          }
          uVar14 = uVar13;
          if (0xf < uVar13) {
            do {
              sVar15 = sVar15 + 10;
              uVar13 = uVar14 >> 1;
              bVar30 = 0x1f < uVar14;
              uVar14 = uVar13;
            } while (bVar30);
          }
          sVar15 = sVar15 + *(short *)(&DAT_1400ff670 + (ulonglong)((uint)uVar13 & 7) * 2) + -0x2b;
        }
        uVar19 = (int)local_c0 + uVar17;
        puVar23 = (ulonglong *)(ulonglong)uVar19;
        if (-1 < (short)((*(short *)(*(longlong *)(param_3 + 0x10) + local_78 * 2) - (short)uVar19)
                         + sVar15 + 10)) goto LAB_1400a7ee9;
        uVar13 = 0;
        if (((short)local_a8 < 2) && ((*(byte *)((longlong)local_b0 + 0x5e) & 2) == 0)) {
          *(byte *)((longlong)puVar1 + 0x2a) = *(byte *)((longlong)puVar1 + 0x2a) | 0x10;
          goto LAB_1400a7ee9;
        }
      }
      uVar14 = local_78;
    }
  }
LAB_1400a8060:
  plVar9 = FUN_1400a44d0(&local_170,puVar23,pbVar26,(ulonglong)param_4);
  if (((int)uVar13 != 0) || (plVar9 == (longlong *)0x0)) goto LAB_1400a8180;
  goto LAB_1400a7920;
}

