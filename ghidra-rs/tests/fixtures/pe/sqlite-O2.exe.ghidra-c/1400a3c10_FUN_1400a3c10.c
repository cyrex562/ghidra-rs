
undefined8
FUN_1400a3c10(ulonglong *param_1,longlong param_2,undefined8 *param_3,uint *param_4,uint *param_5)

{
  longlong lVar1;
  byte bVar2;
  char cVar3;
  short sVar4;
  ulonglong uVar5;
  longlong *plVar6;
  byte bVar7;
  uint uVar8;
  int iVar9;
  undefined1 (*pauVar10) [16];
  byte *pbVar11;
  char *pcVar12;
  ulonglong uVar13;
  uint *puVar14;
  undefined1 *puVar15;
  ulonglong *puVar16;
  uint uVar17;
  int iVar18;
  char *pcVar19;
  ulonglong uVar20;
  ulonglong uVar21;
  ulonglong uVar22;
  byte *pbVar23;
  undefined8 uVar24;
  byte *pbVar25;
  longlong lVar26;
  bool bVar27;
  double local_88;
  undefined8 *local_80;
  ulonglong local_78;
  uint *local_70;
  char *local_68;
  char *local_60;
  uint local_54;
  ulonglong *local_50;
  byte local_42;
  byte local_41;
  
  if (*(int **)(param_2 + 0x20) == (int *)0x0) {
    return 0;
  }
  uVar5 = *param_1;
  iVar9 = **(int **)(param_2 + 0x20);
  local_80 = param_3;
  pauVar10 = FUN_140018730(uVar5,*(byte **)(param_2 + 8),iVar9,
                           (uint)CONCAT71((int7)((ulonglong)param_4 >> 8),1),'\0');
  if (pauVar10 == (undefined1 (*) [16])0x0) {
    return 0;
  }
  if ((*(uint *)(*pauVar10 + 4) & 4) == 0) {
    return 0;
  }
  pbVar25 = *(byte **)(*pauVar10 + 8);
  local_42 = *pbVar25;
  local_78 = CONCAT71(local_78._1_7_,pbVar25[1]);
  local_68 = (char *)CONCAT71(local_68._1_7_,pbVar25[2]);
  uVar8 = 0;
  if (2 < iVar9) {
    pcVar19 = *(char **)(*(longlong *)(param_2 + 0x20) + 0x48);
    if (*pcVar19 != 't') {
      return 0;
    }
    pbVar11 = *(byte **)(pcVar19 + 8);
    bVar7 = *pbVar11;
    uVar8 = (uint)bVar7;
    if (bVar7 == 0) {
      return 0;
    }
    if (pbVar11[1] != 0) {
      return 0;
    }
    if (bVar7 == local_42) {
      return 0;
    }
    if (bVar7 == pbVar25[1]) {
      return 0;
    }
  }
  *param_5 = (uint)((*(uint *)(*pauVar10 + 4) & 8) == 0);
  pbVar25 = *(byte **)(*(longlong *)(param_2 + 0x20) + 8);
  if (pbVar25 == (byte *)0x0) {
    pbVar25 = (byte *)0x0;
  }
  else {
    do {
      if ((pbVar25[5] & 0x10) == 0) goto LAB_1400a3d1c;
      pbVar25 = *(byte **)(pbVar25 + 0x10);
    } while (pbVar25 != (byte *)0x0);
    pbVar25 = (byte *)0x0;
  }
LAB_1400a3d1c:
  pcVar19 = *(char **)(*(longlong *)(param_2 + 0x20) + 0x28);
  bVar7 = *pbVar25;
  uVar21 = (ulonglong)bVar7;
  if (bVar7 == 0x9b) {
    if ((*(byte *)(uVar5 + 0x32) & 0x80) != 0) goto LAB_1400a3d93;
    puVar16 = (ulonglong *)param_1[0x25];
    sVar4 = *(short *)(pbVar25 + 0x30);
    if (puVar16 == (ulonglong *)0x0) {
      local_50 = (ulonglong *)0x0;
      pbVar11 = (byte *)0x0;
      goto LAB_1400a3eb7;
    }
    uVar20 = puVar16[0x11];
    lVar26 = (longlong)(int)sVar4 * 0x38;
    local_70 = param_4;
    if ((*(byte *)((uVar20 - 0x30) + lVar26) & 1) == 0) {
      uVar13 = *puVar16;
      local_60 = pcVar19;
      local_54 = uVar8;
      local_41 = bVar7;
      if (uVar13 == 0) {
        local_50 = (ulonglong *)FUN_140002c10(0x38);
      }
      else {
        local_50 = FUN_14001cfd0(uVar13,0x38);
      }
      uVar21 = (ulonglong)local_41;
      pcVar19 = local_60;
      uVar8 = local_54;
      if (local_50 == (ulonglong *)0x0) goto LAB_1400a3e7c;
      lVar1 = uVar20 + lVar26;
      *local_50 = 0;
      local_50[1] = 0;
      local_50[4] = 0;
      local_50[5] = 0;
      local_50[2] = 0;
      local_50[3] = 0;
      local_50[6] = 0;
      *(undefined2 *)(local_50 + 1) = 1;
      local_50[5] = uVar13;
      uVar13 = *(ulonglong *)(lVar1 + -0x30);
      *local_50 = *(ulonglong *)(lVar1 + -0x38);
      local_50[1] = uVar13;
      local_50[2] = *(ulonglong *)(lVar1 + -0x28);
      uVar13 = local_50[1];
      uVar17 = (ushort)uVar13 & 0xfbff;
      *(ushort *)(local_50 + 1) = (ushort)uVar17;
      if ((((ushort)uVar13 & 0x12) != 0) && ((*(byte *)(uVar20 + lVar26 + -0x2f) & 8) == 0)) {
        *(ushort *)(local_50 + 1) = (ushort)uVar17 | 0x1000;
        FUN_14000d550((longlong *)local_50);
        uVar21 = (ulonglong)local_41;
        uVar17 = (uint)(ushort)local_50[1];
      }
      param_4 = local_70;
      pcVar19 = local_60;
      uVar8 = local_54;
      if ((0x4000400040004U >> ((ulonglong)uVar17 & 0x3f) & 1) == 0) {
LAB_1400a3eb4:
        pbVar11 = (byte *)0x0;
      }
      else if (((~uVar17 & 0x202) == 0) && (*(char *)((longlong)local_50 + 10) == '\x01')) {
        pbVar11 = (byte *)local_50[2];
      }
      else {
        if ((uVar17 & 1) != 0) goto LAB_1400a3eb4;
        pbVar11 = (byte *)FUN_140033110(local_50,1);
        uVar21 = (ulonglong)local_41;
        pcVar19 = local_60;
        uVar8 = local_54;
      }
    }
    else {
LAB_1400a3e7c:
      local_50 = (ulonglong *)0x0;
      pbVar11 = (byte *)0x0;
      param_4 = local_70;
    }
LAB_1400a3eb7:
    uVar17 = 0x80000000;
    if (sVar4 < 0x20) {
      uVar17 = 1 << ((char)sVar4 - 1U & 0x1f);
    }
    *(uint *)(param_1[2] + 0x11c) = *(uint *)(param_1[2] + 0x11c) | uVar17;
    puVar16 = local_50;
  }
  else {
    if (bVar7 != 0x74) {
LAB_1400a3d93:
      puVar16 = (ulonglong *)0x0;
      uVar24 = 0;
      goto LAB_1400a4199;
    }
    pbVar11 = *(byte **)(pbVar25 + 8);
    puVar16 = (ulonglong *)0x0;
  }
  uVar24 = 0;
  if (pbVar11 != (byte *)0x0) {
    bVar7 = *pbVar11;
    if ((bVar7 != 0) && (bVar7 != local_42)) {
      if (bVar7 != (byte)local_78) {
        if (bVar7 != (byte)local_68) {
          iVar9 = 0;
          bVar2 = bVar7;
          do {
            uVar20 = (longlong)iVar9 + 1;
            if ((bVar2 == (byte)uVar8) && (pbVar11[uVar20] != 0)) {
              uVar20 = (ulonglong)(iVar9 + 2);
            }
            iVar9 = (int)uVar20;
            bVar2 = pbVar11[iVar9];
          } while ((((bVar2 != 0) && (bVar2 != local_42)) && (bVar2 != (byte)local_78)) &&
                  (bVar2 != (byte)local_68));
          uVar24 = 0;
          local_70 = param_4;
          if (((iVar9 != 0) && (pbVar11[(longlong)iVar9 + -1] != 0xff)) &&
             ((1 < iVar9 || (bVar7 != (byte)uVar8)))) {
            local_41 = (byte)uVar21;
            uVar17 = 0;
            if (bVar2 == local_42) {
              uVar17 = (uint)(pbVar11[(longlong)iVar9 + 1] == 0);
            }
            *param_4 = uVar17;
            local_60 = pcVar19;
            local_54 = uVar8;
            local_50 = puVar16;
            uVar8 = FUN_1400d1d60((longlong)pbVar11);
            local_78 = (ulonglong)(uVar8 & 0x3fffffff);
            pcVar12 = (char *)FUN_14001cfd0(uVar5,local_78 + 0x49);
            pcVar19 = pcVar12;
            if (pcVar12 != (char *)0x0) {
              pcVar12[0] = '\0';
              pcVar12[1] = '\0';
              pcVar12[2] = '\0';
              pcVar12[3] = '\0';
              pcVar12[4] = '\0';
              pcVar12[5] = '\0';
              pcVar12[6] = '\0';
              pcVar12[7] = '\0';
              pcVar12[8] = '\0';
              pcVar12[9] = '\0';
              pcVar12[10] = '\0';
              pcVar12[0xb] = '\0';
              pcVar12[0xc] = '\0';
              pcVar12[0xd] = '\0';
              pcVar12[0xe] = '\0';
              pcVar12[0xf] = '\0';
              pcVar12[0x30] = '\0';
              pcVar12[0x31] = '\0';
              pcVar12[0x32] = '\0';
              pcVar12[0x33] = '\0';
              pcVar12[0x34] = '\0';
              pcVar12[0x35] = '\0';
              pcVar12[0x36] = '\0';
              pcVar12[0x37] = '\0';
              pcVar12[0x38] = '\0';
              pcVar12[0x39] = '\0';
              pcVar12[0x3a] = '\0';
              pcVar12[0x3b] = '\0';
              pcVar12[0x3c] = '\0';
              pcVar12[0x3d] = '\0';
              pcVar12[0x3e] = '\0';
              pcVar12[0x3f] = '\0';
              pcVar12[0x20] = '\0';
              pcVar12[0x21] = '\0';
              pcVar12[0x22] = '\0';
              pcVar12[0x23] = '\0';
              pcVar12[0x24] = '\0';
              pcVar12[0x25] = '\0';
              pcVar12[0x26] = '\0';
              pcVar12[0x27] = '\0';
              pcVar12[0x28] = '\0';
              pcVar12[0x29] = '\0';
              pcVar12[0x2a] = '\0';
              pcVar12[0x2b] = '\0';
              pcVar12[0x2c] = '\0';
              pcVar12[0x2d] = '\0';
              pcVar12[0x2e] = '\0';
              pcVar12[0x2f] = '\0';
              pcVar12[0x10] = '\0';
              pcVar12[0x11] = '\0';
              pcVar12[0x12] = '\0';
              pcVar12[0x13] = '\0';
              pcVar12[0x14] = '\0';
              pcVar12[0x15] = '\0';
              pcVar12[0x16] = '\0';
              pcVar12[0x17] = '\0';
              pcVar12[0x18] = '\0';
              pcVar12[0x19] = '\0';
              pcVar12[0x1a] = '\0';
              pcVar12[0x1b] = '\0';
              pcVar12[0x1c] = '\0';
              pcVar12[0x1d] = '\0';
              pcVar12[0x1e] = '\0';
              pcVar12[0x1f] = '\0';
              pcVar12[0x40] = '\0';
              pcVar12[0x41] = '\0';
              pcVar12[0x42] = '\0';
              pcVar12[0x43] = '\0';
              pcVar12[0x44] = '\0';
              pcVar12[0x45] = '\0';
              pcVar12[0x46] = '\0';
              pcVar12[0x47] = '\0';
              *pcVar12 = 't';
              pcVar12[0x32] = -1;
              pcVar12[0x33] = -1;
              pbVar23 = (byte *)(pcVar12 + 0x48);
              *(byte **)(pcVar12 + 8) = pbVar23;
              local_68 = pcVar12;
              if (local_78 != 0) {
                FUN_1400d2d90((undefined8 *)pbVar23,(undefined8 *)pbVar11,local_78);
              }
              local_68[local_78 + 0x48] = '\0';
              local_68[0x28] = '\x01';
              local_68[0x29] = '\0';
              local_68[0x2a] = '\0';
              local_68[0x2b] = '\0';
              local_68[(longlong)iVar9 + 0x48] = '\0';
              if (iVar9 < 1) {
                uVar13 = 0;
                pcVar19 = local_68;
                uVar20 = local_78;
              }
              else {
                uVar13 = 0;
                pcVar19 = (char *)0x0;
                do {
                  iVar18 = (int)pcVar19;
                  bVar27 = (int)(char)pbVar23[iVar18] == (local_54 & 0xff);
                  uVar21 = (ulonglong)bVar27;
                  uVar20 = (ulonglong)pbVar23[(int)(iVar18 + (uint)bVar27)];
                  pbVar23[uVar13] = pbVar23[(int)(iVar18 + (uint)bVar27)];
                  uVar13 = uVar13 + 1;
                  uVar8 = iVar18 + (uint)bVar27 + 1;
                  pcVar19 = (char *)(ulonglong)uVar8;
                } while ((int)uVar8 < iVar9);
              }
              uVar22 = uVar13 & 0xffffffff;
              pbVar23[uVar22] = 0;
              if (((*local_60 != -0x5a) ||
                  (puVar14 = FUN_14007bd30(local_60,pcVar19,uVar20,uVar21), (char)puVar14 != 'B'))
                 || ((pcVar19 = local_68, (local_60[7] & 3U) == 0 &&
                     ((*(longlong *)(local_60 + 0x40) != 0 &&
                      (*(char *)(*(longlong *)(local_60 + 0x40) + 0x3f) == '\x01')))))) {
                uVar8 = (uint)uVar13;
                iVar9 = FUN_140033c30(pbVar23,&local_88,uVar8,1);
                if ((0 < iVar9) || ((uVar8 == 1 && (*pbVar23 == 0x2d)))) {
LAB_1400a410e:
                  FUN_14004fd70(uVar5,local_68);
                  FUN_14000d600((longlong *)local_50);
                  return 0;
                }
                cVar3 = pcVar12[uVar22 + 0x47];
                pcVar12[uVar22 + 0x47] = cVar3 + '\x01';
                iVar9 = FUN_140033c30(pbVar23,&local_88,uVar8,1);
                pcVar12[uVar22 + 0x47] = cVar3;
                if (0 < iVar9) goto LAB_1400a410e;
                pcVar19 = local_68;
              }
            }
            *local_80 = pcVar19;
            uVar24 = 1;
            puVar16 = local_50;
            if (local_41 == 0x9b) {
              uVar8 = 0x80000000;
              if ((short)*(undefined4 *)(pbVar25 + 0x30) < 0x20) {
                uVar8 = 1 << ((char)*(undefined4 *)(pbVar25 + 0x30) - 1U & 0x1f);
              }
              plVar6 = (longlong *)param_1[2];
              *(uint *)((longlong)plVar6 + 0x11c) = *(uint *)((longlong)plVar6 + 0x11c) | uVar8;
              if ((*local_70 != 0) && (*(char *)(*(longlong *)(pbVar25 + 8) + 1) != '\0')) {
                if (*(char *)((longlong)param_1 + 0x1f) == '\0') {
                  uVar8 = (int)param_1[7] + 1;
                  *(uint *)(param_1 + 7) = uVar8;
                }
                else {
                  bVar7 = *(char *)((longlong)param_1 + 0x1f) - 1;
                  *(byte *)((longlong)param_1 + 0x1f) = bVar7;
                  uVar8 = *(uint *)((longlong)param_1 + (ulonglong)bVar7 * 4 + 200);
                }
                FUN_140074a40(param_1,pbVar25,(ulonglong)uVar8);
                if (*(char *)(*plVar6 + 99) == '\0') {
                  puVar15 = (undefined1 *)
                            (plVar6[0x12] + (longlong)(int)plVar6[0x13] * 0x18 + -0x18);
                }
                else {
                  puVar15 = &DAT_14011eb68;
                }
                *(undefined4 *)(puVar15 + 0xc) = 0;
                puVar16 = local_50;
                if (uVar8 != 0) {
                  bVar7 = *(byte *)((longlong)param_1 + 0x1f);
                  if ((ulonglong)bVar7 < 8) {
                    *(byte *)((longlong)param_1 + 0x1f) = bVar7 + 1;
                    *(uint *)((longlong)param_1 + (ulonglong)bVar7 * 4 + 200) = uVar8;
                  }
                }
              }
            }
          }
        }
      }
    }
  }
LAB_1400a4199:
  FUN_14000d600((longlong *)puVar16);
  return uVar24;
}

