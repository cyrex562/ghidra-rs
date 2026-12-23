
void FUN_1400a5120(longlong *param_1,ulonglong param_2)

{
  ushort uVar1;
  undefined4 uVar2;
  int *piVar3;
  longlong lVar4;
  longlong lVar5;
  ushort uVar6;
  char cVar7;
  bool bVar8;
  short sVar9;
  short sVar10;
  int iVar11;
  uint uVar12;
  undefined8 uVar13;
  ulonglong uVar14;
  undefined7 extraout_var;
  undefined7 extraout_var_00;
  uint uVar15;
  int iVar16;
  longlong lVar17;
  byte *pbVar18;
  char cVar19;
  longlong *plVar20;
  undefined8 *puVar21;
  byte *pbVar22;
  undefined *puVar23;
  ulonglong uVar24;
  ulonglong uVar25;
  ulonglong *puVar26;
  longlong lVar27;
  longlong *plVar28;
  ulonglong *puVar29;
  byte *pbVar30;
  byte *pbVar31;
  bool bVar32;
  undefined8 local_178;
  code *pcStack_170;
  undefined8 local_168;
  undefined8 uStack_160;
  undefined8 local_158;
  byte **local_150;
  byte local_148 [8];
  undefined2 *puStack_140;
  undefined2 *local_138;
  longlong lStack_130;
  undefined8 local_128;
  undefined8 uStack_120;
  undefined8 local_118;
  undefined8 uStack_110;
  undefined8 local_108;
  undefined8 uStack_100;
  undefined8 local_f8;
  int6 iStack_f0;
  undefined2 uStack_ea;
  undefined8 local_e8;
  undefined8 uStack_e0;
  byte *local_d0;
  undefined4 local_c8;
  int *local_c0;
  ulonglong local_b8;
  int *local_b0;
  undefined2 local_a4;
  undefined2 local_a2;
  undefined8 *local_a0;
  undefined8 *local_98;
  undefined2 local_8a;
  ulonglong *local_88;
  longlong *local_80;
  longlong local_78;
  uint local_6c;
  ulonglong local_68;
  ulonglong *local_60;
  
  local_b8 = param_2;
  local_8a = 0xffff;
  puVar26 = (ulonglong *)param_1[3];
  local_98 = (undefined8 *)*param_1;
  lVar27 = local_98[1];
  lVar17 = (ulonglong)(byte)puVar26[2] * 0x70;
  local_78 = *(longlong *)(lVar27 + 0x28 + lVar17);
  uVar15 = *(uint *)(lVar27 + 0x48 + lVar17);
  if ((uVar15 & 2) == 0) {
    if ((*(byte *)(local_78 + 0x30) & 0x80) == 0) {
      local_f8 = 0;
      uStack_e0 = 0;
      local_148[0] = 0;
      local_148[1] = 0;
      local_148[2] = 0;
      local_148[3] = 0;
      local_148[4] = 0;
      local_148[5] = 0;
      local_148[6] = 0;
      local_148[7] = 0;
      local_108 = 0;
      uStack_100 = 0;
      local_118 = 0;
      uStack_110 = 0;
      local_128 = 0;
      uStack_120 = 0;
      puStack_140 = &local_8a;
      local_138 = &local_a4;
      lStack_130 = local_78;
      _iStack_f0 = CONCAT26(1,(uint6)*(ushort *)(local_78 + 0x3c) << 0x20);
      local_e8 = 0x300050001;
      local_a4 = *(undefined2 *)(local_78 + 0x3a);
      local_a2 = 0;
      pbVar31 = local_148;
      if ((uVar15 & 1) == 0) {
        uStack_120 = *(undefined8 *)(local_78 + 0x10);
      }
    }
    else {
      pbVar31 = *(byte **)(local_78 + 0x10);
    }
  }
  else {
    pbVar31 = *(byte **)(lVar27 + lVar17 + 0x70);
  }
  local_a0 = (undefined8 *)param_1[1];
  iVar11 = 0;
  local_80 = param_1;
  local_60 = puVar26;
  local_88 = (ulonglong *)(lVar27 + lVar17 + 8);
  if ((((param_1[4] == 0) && ((*(byte *)((longlong)local_98 + 0x3c) & 0x20) == 0)) &&
      ((*(byte *)(*(longlong *)*local_98 + 0x31) & 0x80) != 0)) &&
     (((uVar15 & 3) == 0 && ((uVar15 & 0x28) == 0 && (*(uint *)(local_78 + 0x30) & 0x80) == 0)))) {
    uVar1 = *(ushort *)(local_78 + 0x3a);
    uVar14 = (ulonglong)uVar1;
    iVar11 = 0;
    uVar15 = 0;
    puVar23 = (undefined *)0x0;
    if (10 < (short)uVar1) {
      uVar24 = 0x28;
      if (0xff < uVar1) {
        uVar24 = 0x28;
        uVar25 = uVar14;
        do {
          uVar24 = (ulonglong)((int)uVar24 + 0x28);
          uVar14 = uVar25 >> 4;
          bVar8 = 0xfff < uVar25;
          uVar25 = uVar14;
        } while (bVar8);
      }
      if (0xf < uVar14) {
        uVar25 = uVar14;
        do {
          uVar24 = (ulonglong)((int)uVar24 + 10);
          uVar14 = uVar25 >> 1;
          bVar8 = 0x1f < uVar25;
          uVar25 = uVar14;
        } while (bVar8);
      }
      puVar26 = (ulonglong *)(ulonglong)((uint)uVar14 & 7);
      puVar23 = &DAT_1400ff670;
      uVar15 = (int)CONCAT62((int6)(uVar24 >> 0x10),
                             (short)uVar24 + *(short *)(&DAT_1400ff670 + (longlong)puVar26 * 2)) -
               0x2b;
    }
    if (0 < *(int *)((longlong)local_a0 + 0x14)) {
      plVar20 = (longlong *)local_a0[4];
      plVar28 = plVar20 + (longlong)*(int *)((longlong)local_a0 + 0x14) * 7;
      uVar6 = (ushort)uVar15;
      local_6c = (uVar1 + uVar15) - 10;
      local_b0 = (int *)(ulonglong)(uVar15 & 0xffff);
      local_68 = (ulonglong)(uint)(int)(short)(0x2b - uVar6);
      do {
        iVar11 = 0;
        if ((((plVar20[5] & local_60[1]) == 0) &&
            (*(int *)((longlong)plVar20 + 0x1c) == *(int *)((longlong)local_88 + 0x44))) &&
           (((*(ushort *)((longlong)plVar20 + 0x14) & 0x82) != 0 &&
            ((((*(byte *)((longlong)local_88 + 0x3c) & 8) == 0 ||
              (-1 < (char)*(ushort *)((longlong)plVar20 + 0x14))) ||
             (iVar11 = 0, (*(uint *)(*plVar20 + 4) & 1) != 0)))))) {
          iVar11 = 0;
          if (-1 < (longlong)(int)plVar20[4]) {
            bVar8 = FUN_1400a4840(*plVar20,(ulonglong)
                                           *(byte *)(*(longlong *)(local_88[4] + 8) + 0xc +
                                                    (longlong)(int)plVar20[4] * 0x18),puVar23,
                                  puVar26);
            iVar11 = 0;
            if ((int)CONCAT71(extraout_var_00,bVar8) != 0) {
              *(undefined2 *)(local_60 + 3) = 1;
              local_60[4] = 0;
              *(undefined4 *)((longlong)local_60 + 0x2c) = 1;
              *(longlong **)local_60[7] = plVar20;
              if ((*(char *)(local_78 + 0x3f) == '\x02') ||
                 (uVar12 = uVar15 + uVar1 + 0x1c, (*(byte *)(local_78 + 0x31) & 0x40) != 0)) {
                uVar12 = local_6c;
              }
              sVar10 = 0;
              if (0 < (short)uVar12) {
                sVar10 = (short)uVar12;
              }
              *(short *)((longlong)local_60 + 0x12) = sVar10;
              *(undefined2 *)((longlong)local_60 + 0x16) = 0x2b;
              if ((short)uVar6 < 0x2b) {
                sVar10 = (-7 < (short)uVar6) + 0x2b;
                if (0xb < (short)uVar6) {
                  sVar10 = (byte)(&DAT_140105ab0)[local_68] + 0x2b;
                }
              }
              else {
                sVar10 = uVar6 + (uVar6 < 0x5d);
                if (uVar6 < 0x4b) {
                  sVar10 = *(byte *)((longlong)local_b0 + 0x140105a85) + uVar6;
                }
              }
              *(short *)((longlong)local_60 + 0x14) = sVar10;
              *(undefined4 *)(local_60 + 5) = 0x4000;
              *local_60 = plVar20[5] | local_b8;
              uVar13 = FUN_1400a6b60(local_80,local_60);
              iVar11 = (int)uVar13;
            }
          }
        }
      } while ((iVar11 == 0) && (plVar20 = plVar20 + 7, plVar20 < plVar28));
    }
  }
  if ((iVar11 != 0) || (pbVar31 == (byte *)0x0)) {
    return;
  }
  cVar19 = '\x01';
  puVar26 = local_60;
  puVar29 = local_88;
  plVar20 = local_80;
LAB_1400a52b0:
  if (((*(byte **)(pbVar31 + 0x48) == (byte *)0x0) ||
      (uVar13 = FUN_1400a7460(*(uint *)((longlong)puVar29 + 0x44),
                              *(uint *)((longlong)puVar29 + 0x3c) >> 5 & 1,local_a0,
                              *(byte **)(pbVar31 + 0x48)), (int)uVar13 != 0)) &&
     ((pbVar31[0x65] & 1) == 0)) {
    uVar14 = (ulonglong)**(ushort **)(pbVar31 + 0x10);
    *(undefined4 *)((longlong)puVar26 + 0x2c) = 0;
    *(undefined1 *)((longlong)puVar26 + 0x11) = 0;
    *(undefined2 *)((longlong)puVar26 + 0x12) = 0;
    *puVar26 = local_b8;
    *(ulonglong *)((longlong)puVar26 + 0x16) = uVar14;
    puVar26[4] = (ulonglong)pbVar31;
    if (((pbVar31[100] & 4) == 0) && (piVar3 = *(int **)(*plVar20 + 0x10), piVar3 != (int *)0x0)) {
      iVar11 = *piVar3;
      bVar8 = true;
      if (0 < iVar11) {
        local_6c = *(uint *)((longlong)puVar29 + 0x44);
        local_c0 = piVar3;
        local_b0 = piVar3 + 2;
        lVar27 = 0;
        local_68 = uVar14;
LAB_1400a55f0:
        pbVar30 = *(byte **)(local_b0 + lVar27 * 8);
        while( true ) {
          if (pbVar30 == (byte *)0x0) break;
          while( true ) {
            if ((*(uint *)(pbVar30 + 4) & 0x41000) == 0) {
              if ((*pbVar30 != 0xa6) || (*(uint *)(pbVar30 + 0x2c) != local_6c)) {
                lVar17 = *(longlong *)(pbVar31 + 0x50);
                if (lVar17 == 0) goto LAB_1400a55e0;
                uVar24 = (ulonglong)*(ushort *)(pbVar31 + 0x5e);
                if (*(ushort *)(pbVar31 + 0x5e) == 0) goto LAB_1400a55e0;
                uVar14 = 0;
                goto LAB_1400a56f0;
              }
              if (*(short *)(pbVar30 + 0x30) < 0) {
                bVar8 = false;
                goto LAB_1400a588e;
              }
              if ((ulonglong)*(ushort *)(pbVar31 + 0x5e) == 0) goto LAB_1400a55e0;
              uVar24 = 0;
              goto LAB_1400a5690;
            }
            if ((*(uint *)(pbVar30 + 4) & 0x40000) != 0) break;
            pbVar30 = *(byte **)(pbVar30 + 0x10);
            if (pbVar30 == (byte *)0x0) goto LAB_1400a55e0;
          }
          pbVar30 = *(byte **)(*(longlong *)(pbVar30 + 0x20) + 8);
        }
        goto LAB_1400a55e0;
      }
    }
    else {
      bVar8 = true;
    }
    goto LAB_1400a5362;
  }
  iVar11 = 0;
  goto LAB_1400a54d0;
  while (uVar24 = uVar24 + 1, *(ushort *)(pbVar31 + 0x5e) != uVar24) {
LAB_1400a5690:
    if (*(short *)(pbVar30 + 0x30) == *(short *)(*(longlong *)(pbVar31 + 8) + uVar24 * 2)) {
      bVar8 = false;
      puVar26 = local_60;
      plVar20 = local_80;
      goto LAB_1400a5362;
    }
  }
  goto LAB_1400a55e0;
LAB_1400a56f0:
  do {
    if (*(short *)(*(longlong *)(pbVar31 + 8) + uVar14 * 2) == -2) {
      pbVar22 = *(byte **)(lVar17 + 8 + uVar14 * 0x20);
      pbVar18 = pbVar30;
      do {
        if ((*(uint *)(pbVar18 + 4) & 0x41000) == 0) goto joined_r0x0001400a5745;
        if ((*(uint *)(pbVar18 + 4) & 0x40000) == 0) {
          pbVar18 = pbVar18 + 0x10;
        }
        else {
          pbVar18 = (byte *)(*(longlong *)(pbVar18 + 0x20) + 8);
        }
        pbVar18 = *(byte **)pbVar18;
      } while (pbVar18 != (byte *)0x0);
      pbVar18 = (byte *)0x0;
joined_r0x0001400a5745:
      for (; pbVar22 != (byte *)0x0; pbVar22 = *(byte **)(*(longlong *)(pbVar22 + 0x20) + 8)) {
        while( true ) {
          if ((*(uint *)(pbVar22 + 4) & 0x41000) == 0) goto LAB_1400a5781;
          if ((*(uint *)(pbVar22 + 4) & 0x40000) != 0) break;
          pbVar22 = *(byte **)(pbVar22 + 0x10);
          if (pbVar22 == (byte *)0x0) goto LAB_1400a577e;
        }
      }
LAB_1400a577e:
      pbVar22 = (byte *)0x0;
LAB_1400a5781:
      cVar7 = FUN_14007c680((longlong *)0x0,pbVar18,pbVar22,(ulonglong)local_6c);
      if ((int)CONCAT71(extraout_var,cVar7) == 0) {
        bVar8 = false;
        uVar14 = local_68;
        puVar26 = local_60;
        puVar29 = local_88;
        plVar20 = local_80;
        goto LAB_1400a5362;
      }
      uVar24 = (ulonglong)*(ushort *)(pbVar31 + 0x5e);
    }
    uVar14 = uVar14 + 1;
  } while (uVar14 < uVar24);
  iVar11 = *local_c0;
  uVar14 = local_68;
  puVar29 = local_88;
LAB_1400a55e0:
  lVar27 = lVar27 + 1;
  if (iVar11 <= lVar27) goto LAB_1400a588e;
  goto LAB_1400a55f0;
LAB_1400a588e:
  puVar26 = local_60;
  plVar20 = local_80;
LAB_1400a5362:
  sVar10 = (short)uVar14;
  if ((~*(uint *)(pbVar31 + 100) & 3) == 0) {
    *(undefined4 *)(puVar26 + 5) = 0x100;
    cVar7 = cVar19;
    if (bVar8) {
      cVar7 = '\0';
    }
    *(char *)((longlong)puVar26 + 0x11) = cVar7;
    sVar9 = sVar10 + 0x10;
LAB_1400a538f:
    sVar10 = (short)uVar14;
    *(short *)((longlong)puVar26 + 0x14) = sVar9;
  }
  else {
    if ((*(uint *)(pbVar31 + 100) & 0x20) == 0) {
      bVar32 = (puVar29[0xb] & *(ulonglong *)(pbVar31 + 0x68)) == 0;
      iVar11 = (bVar32 | 8) << 6;
    }
    else {
      bVar32 = true;
      iVar11 = 0x240;
    }
    *(int *)(puVar26 + 5) = iVar11;
    cVar7 = cVar19;
    if (((((bVar8) && (cVar7 = '\0', (*(byte *)(local_78 + 0x30) & 0x80) == 0)) &&
         (*(longlong *)(pbVar31 + 0x48) == 0)) && ((puVar29[8] & 2) == 0)) &&
       ((((!bVar32 || ((pbVar31[100] & 4) != 0)) ||
         ((*(short *)(local_78 + 0x3c) <= *(short *)(pbVar31 + 0x5c) ||
          (((*(byte *)((longlong)local_98 + 0x3c) & 4) != 0 || (DAT_14011ca2f == '\0')))))) ||
        ((*(byte *)(*(longlong *)*local_98 + 0x5c) & 0x20) != 0)))) goto LAB_1400a54a7;
    local_68 = uVar14;
    *(char *)((longlong)puVar26 + 0x11) = cVar7;
    sVar9 = (short)((*(short *)(pbVar31 + 0x5c) * 0xf) / (int)*(short *)(local_78 + 0x3c)) + sVar10
            + 1;
    *(short *)((longlong)puVar26 + 0x14) = sVar9;
    if (!bVar32) {
      iVar11 = (int)uVar14 + 0x10;
      sVar10 = (short)iVar11;
      if (0 < *(int *)((longlong)local_98 + 0x84)) {
        uVar2 = *(undefined4 *)((longlong)puVar29 + 0x44);
        lVar27 = 0x14;
        lVar17 = 0;
        puVar21 = local_98;
        do {
          sVar10 = (short)iVar11;
          lVar4 = puVar21[0x12];
          lVar5 = *(longlong *)(lVar4 + -0x14 + lVar27);
          local_178 = 0;
          local_168 = 0;
          uStack_160 = 0;
          local_158 = 0;
          pcStack_170 = FUN_1400a82d0;
          local_150 = &local_d0;
          local_d0 = pbVar31;
          local_c8 = uVar2;
          if (lVar5 != 0) {
            FUN_14007c080((longlong)&local_178,lVar5);
            puVar21 = local_98;
            if (local_158._4_2_ != 0) break;
          }
          uVar1 = *(ushort *)(lVar4 + -4 + lVar27);
          uVar15 = (uint)uVar1;
          if (0 < (short)uVar1) {
            uVar15 = -(uint)((*(byte *)(lVar4 + lVar27) & 0x82) == 0) | 0xffec;
          }
          iVar11 = uVar15 + iVar11;
          sVar10 = (short)iVar11;
          lVar17 = lVar17 + 1;
          lVar27 = lVar27 + 0x38;
        } while (lVar17 < *(int *)((longlong)puVar21 + 0x84));
        sVar9 = *(short *)((longlong)local_60 + 0x14);
        puVar26 = local_60;
        puVar29 = local_88;
        plVar20 = local_80;
      }
      iVar11 = (int)sVar9;
      iVar16 = (int)sVar10;
      uVar14 = local_68;
      if (sVar9 < sVar10) {
        if (iVar11 + 0x31 < iVar16) {
          sVar9 = sVar10;
        }
        else if (iVar11 + 0x1f < iVar16) {
          sVar9 = sVar10 + 1;
        }
        else {
          sVar9 = (ushort)(byte)(&DAT_140105ab0)[iVar16 - iVar11] + sVar10;
        }
      }
      else if (iVar11 <= iVar16 + 0x31) {
        if (iVar16 + 0x1f < iVar11) {
          sVar9 = sVar9 + 1;
        }
        else {
          sVar9 = (ushort)(byte)(&DAT_140105ab0)[iVar11 - iVar16] + sVar9;
        }
      }
      goto LAB_1400a538f;
    }
  }
  FUN_1400a7530((longlong)local_a0,puVar26,sVar10);
  uVar13 = FUN_1400a6b60(plVar20,puVar26);
  *(short *)((longlong)puVar26 + 0x16) = sVar10;
  if ((int)uVar13 != 0) {
    return;
  }
LAB_1400a54a7:
  *(undefined1 *)(plVar20 + 5) = 0;
  uVar14 = FUN_1400a7690(plVar20,puVar29,pbVar31,(byte *)0x0);
  iVar11 = (int)uVar14;
  if ((char)plVar20[5] == '\x01') {
    *(byte *)(local_78 + 0x31) = *(byte *)(local_78 + 0x31) | 1;
  }
LAB_1400a54d0:
  if ((puVar29[8] & 2) != 0) {
    return;
  }
  if (iVar11 != 0) {
    return;
  }
  pbVar31 = *(byte **)(pbVar31 + 0x28);
  cVar19 = cVar19 + '\x01';
  if (pbVar31 == (byte *)0x0) {
    return;
  }
  goto LAB_1400a52b0;
}

