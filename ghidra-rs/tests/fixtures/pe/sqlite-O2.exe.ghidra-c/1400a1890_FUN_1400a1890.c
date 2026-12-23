
/* WARNING: Removing unreachable block (ram,0x0001400a2129) */

void FUN_1400a1890(longlong param_1,longlong *param_2,int param_3)

{
  ushort *puVar1;
  undefined2 uVar2;
  undefined8 *puVar3;
  ulonglong *puVar4;
  code *pcVar5;
  longlong *plVar6;
  byte bVar7;
  bool bVar8;
  ushort uVar9;
  short sVar10;
  int iVar11;
  int iVar12;
  uint uVar13;
  undefined8 uVar14;
  ulonglong uVar15;
  byte *pbVar16;
  longlong lVar17;
  undefined7 extraout_var;
  char *pcVar18;
  char *pcVar19;
  longlong lVar20;
  char *pcVar21;
  char *pcVar22;
  ulonglong *puVar23;
  byte *pbVar24;
  char *pcVar25;
  byte bVar26;
  ulonglong uVar27;
  undefined **ppuVar28;
  ulonglong uVar29;
  int iVar30;
  uint uVar31;
  byte *pbVar32;
  short sVar33;
  char cVar34;
  byte *pbVar35;
  longlong lVar36;
  undefined1 uVar37;
  longlong lVar38;
  ushort uVar39;
  int *piVar40;
  int *piVar41;
  undefined1 local_d0 [8];
  char *local_c8;
  ulonglong local_c0;
  uint local_b4;
  ulonglong local_b0;
  int *local_a8;
  uint local_9c;
  uint local_98;
  int iStack_94;
  longlong local_90;
  longlong local_88;
  byte *local_80;
  ulonglong *local_78;
  ulonglong local_70;
  longlong *local_68;
  int local_5c;
  
  puVar3 = (undefined8 *)*param_2;
  local_c8 = (char *)0x0;
  local_9c = 0;
  local_b4 = 0;
  puVar23 = (ulonglong *)*puVar3;
  uVar29 = *puVar23;
  if (*(char *)(uVar29 + 99) != '\0') {
    return;
  }
  lVar36 = param_2[4];
  local_88 = (longlong)param_3 * 0x38;
  local_a8 = (int *)(puVar3 + 0x4b);
  pbVar24 = *(byte **)(lVar36 + local_88);
  local_90 = param_1;
  if (*(char **)(pbVar24 + 0x10) == (char *)0x0) {
    local_b0 = 0;
  }
  else {
    local_b0 = FUN_1400a2d90(local_a8,*(char **)(pbVar24 + 0x10));
  }
  bVar26 = *pbVar24;
  local_80 = pbVar24;
  local_78 = puVar23;
  local_70 = uVar29;
  local_68 = param_2;
  local_5c = param_3;
  if (bVar26 == 0x32) {
    uVar29 = 0;
  }
  else {
    if (bVar26 == 0x31) {
      uVar14 = FUN_14007d200((longlong *)puVar23,(longlong)pbVar24);
      if ((int)uVar14 != 0) {
        return;
      }
      piVar40 = *(int **)(pbVar24 + 0x20);
      if ((pbVar24[5] & 8) != 0) {
        uVar29 = FUN_1400a2af0(puVar3 + 0x4b,(longlong)piVar40);
        goto LAB_1400a19fa;
      }
      if (piVar40 != (int *)0x0) {
        iVar11 = *piVar40;
        if (0 < iVar11) {
          piVar41 = piVar40 + 2;
          uVar29 = 0;
          lVar38 = 0;
          do {
            if (*(char **)piVar41 != (char *)0x0) {
              uVar15 = FUN_1400a2d90((undefined4 *)(puVar3 + 0x4b),*(char **)piVar41);
              uVar29 = uVar29 | uVar15;
              iVar11 = *piVar40;
            }
            lVar38 = lVar38 + 1;
            piVar41 = piVar41 + 8;
          } while (lVar38 < iVar11);
          goto LAB_1400a19fd;
        }
      }
    }
    else if (*(char **)(pbVar24 + 0x18) != (char *)0x0) {
      uVar29 = FUN_1400a2d90((undefined4 *)(puVar3 + 0x4b),*(char **)(pbVar24 + 0x18));
LAB_1400a19fa:
      goto LAB_1400a19fd;
    }
    uVar29 = 0;
  }
LAB_1400a19fd:
  pbVar24 = local_80;
  lVar36 = lVar36 + local_88;
  *(ulonglong *)(lVar36 + 0x28) = uVar29;
  piVar40 = (int *)(puVar3 + 0x4b);
  *piVar40 = 0;
  uVar15 = FUN_1400a2d90(piVar40,(char *)local_80);
  plVar6 = local_68;
  uVar29 = local_70;
  if (*piVar40 != 0) {
    *(byte *)(lVar36 + 0x13) = *(byte *)(lVar36 + 0x13) | 0x10;
  }
  uVar31 = *(uint *)(pbVar24 + 4);
  if ((uVar31 & 1) != 0) {
    if (0 < (longlong)*(int *)((longlong)puVar3 + 0x25c)) {
      uVar27 = 0;
      do {
        if (*(int *)((longlong)puVar3 + uVar27 * 4 + 0x260) == *(int *)(pbVar24 + 0x34)) {
          local_c0 = 1L << ((byte)uVar27 & 0x3f);
          uVar15 = uVar15 | 1L << (uVar27 & 0x3f);
          if (uVar15 >> 1 < local_c0) {
            local_c0 = local_c0 - 1;
            goto LAB_1400a1a7f;
          }
          break;
        }
        uVar27 = uVar27 + 1;
      } while ((longlong)*(int *)((longlong)puVar3 + 0x25c) != uVar27);
    }
    FUN_1400117e0((longlong *)local_78);
    return;
  }
  local_c0 = 0;
LAB_1400a1a7f:
  *(ulonglong *)(lVar36 + 0x30) = uVar15;
  *(undefined8 *)(lVar36 + 0x18) = 0xffffffffffffffff;
  *(undefined2 *)(lVar36 + 0x14) = 0;
  uVar13 = (uint)bVar26;
  if ((uVar13 < 0x3a) && ((0x3e6200000000000U >> ((ulonglong)uVar13 & 0x3f) & 1) != 0)) {
    for (pbVar16 = *(byte **)(pbVar24 + 0x10); pbVar16 != (byte *)0x0;
        pbVar16 = *(byte **)(pbVar16 + 0x10)) {
      if ((pbVar16[5] & 0x10) == 0) goto LAB_1400a1ae3;
    }
    pbVar16 = (byte *)0x0;
LAB_1400a1ae3:
    for (pbVar32 = *(byte **)(pbVar24 + 0x18); pbVar32 != (byte *)0x0;
        pbVar32 = *(byte **)(pbVar32 + 0x10)) {
      if ((pbVar32[5] & 0x10) == 0) goto LAB_1400a1b01;
    }
    pbVar32 = (byte *)0x0;
LAB_1400a1b01:
    uVar39 = 0x800;
    if ((*(ulonglong *)(lVar36 + 0x28) & local_b0) == 0) {
      uVar39 = 0x1fff;
    }
    if (0 < (longlong)*(int *)(lVar36 + 0x24)) {
      pbVar16 = *(byte **)(*(longlong *)(pbVar16 + 0x20) + -0x18 +
                          (longlong)*(int *)(lVar36 + 0x24) * 0x20);
    }
    bVar7 = *pbVar16;
    pbVar24 = pbVar16;
    if (((byte)(bVar26 - 0x36) < 4) && (bVar7 == 0xb0)) {
      pbVar24 = *(byte **)(*(longlong *)(pbVar16 + 0x20) + 8);
      bVar7 = *pbVar24;
    }
    if (bVar7 == 0xa6) {
      local_98 = *(uint *)(pbVar24 + 0x2c);
      iStack_94 = (int)*(short *)(pbVar24 + 0x30);
LAB_1400a1b95:
      *(uint *)(lVar36 + 0x1c) = local_98;
      *(int *)(lVar36 + 0x20) = iStack_94;
      if (uVar13 == 0x2d) {
        uVar9 = 0x80;
      }
      else if (uVar13 == 0x31) {
        uVar9 = 1;
      }
      else if (bVar26 == 0x32) {
        uVar9 = 0x100;
      }
      else {
        uVar9 = (ushort)(2 << (bVar26 - 0x35 & 0x1f));
      }
      *(ushort *)(lVar36 + 0x14) = uVar39 & uVar9;
    }
    else if ((local_b0 - 1 < (local_b0 ^ local_b0 - 1)) &&
            (uVar14 = FUN_1400a4330(local_90,local_b0,&local_98,pbVar24), (int)uVar14 != 0))
    goto LAB_1400a1b95;
    if (bVar26 == 0x2d) {
      *(byte *)(lVar36 + 0x13) = *(byte *)(lVar36 + 0x13) | 8;
    }
    if (pbVar32 != (byte *)0x0) {
      bVar7 = *pbVar32;
      pbVar35 = pbVar32;
      if (((byte)(bVar26 - 0x36) < 4) && (bVar7 == 0xb0)) {
        pbVar35 = *(byte **)(*(longlong *)(pbVar32 + 0x20) + 8);
        bVar7 = *pbVar35;
      }
      if (bVar7 == 0xa6) {
        local_98 = *(uint *)(pbVar35 + 0x2c);
        iStack_94 = (int)*(short *)(pbVar35 + 0x30);
      }
      else {
        uVar29 = *(ulonglong *)(lVar36 + 0x28);
        if (((uVar29 ^ uVar29 - 1) <= uVar29 - 1) ||
           (uVar14 = FUN_1400a4330(local_90,uVar29,&local_98,pbVar35), (int)uVar14 == 0))
        goto LAB_1400a1cd1;
      }
      uVar29 = local_70;
      pbVar24 = local_80;
      if ((pbVar32[4] & 8) == 0) {
        if (*(int *)(lVar36 + 0x1c) < 0) {
          sVar33 = 0;
          lVar38 = lVar36;
          pbVar16 = local_80;
        }
        else {
          if (local_80 == (byte *)0x0) {
            if (*(char *)(local_70 + 99) != '\0') {
              return;
            }
            pbVar16 = (byte *)0x0;
          }
          else {
            pbVar35 = (byte *)0x0;
            pbVar16 = (byte *)FUN_14007fd20(local_70,(char *)local_80,0,(undefined8 *)0x0);
            if (*(char *)(uVar29 + 99) != '\0') {
              if (pbVar16 == (byte *)0x0) {
                return;
              }
              FUN_14004fd70(local_70,(char *)pbVar16);
              return;
            }
          }
          iVar11 = FUN_1400a15c0(local_68,(char *)pbVar16,3);
          if (iVar11 == 0) {
            return;
          }
          lVar20 = local_68[4];
          lVar17 = (longlong)iVar11 * 0x38;
          lVar36 = lVar20 + lVar17;
          *(int *)(lVar20 + 0x18 + lVar17) = local_5c;
          lVar38 = lVar20 + local_88;
          *(undefined2 *)(lVar20 + 0x10 + lVar17) = *(undefined2 *)(lVar20 + 0x10 + local_88);
          pcVar18 = (char *)(lVar20 + 0x16 + local_88);
          *pcVar18 = *pcVar18 + '\x01';
          if (bVar26 == 0x2d) {
            *(byte *)(lVar36 + 0x13) = *(byte *)(lVar36 + 0x13) | 8;
          }
          *(byte *)(lVar38 + 0x12) = *(byte *)(lVar38 + 0x12) | 8;
          bVar8 = FUN_1400a3000(local_78,pbVar16,local_88,pbVar35);
          if ((int)CONCAT71(extraout_var,bVar8) == 0) {
            sVar33 = 0;
          }
          else {
            *(byte *)(lVar38 + 0x15) = *(byte *)(lVar38 + 0x15) | 8;
            sVar33 = 0x800;
          }
        }
        FUN_1400a3130(local_78,pbVar16);
        *(ulonglong *)(lVar36 + 0x1c) = CONCAT44(iStack_94,local_98);
        *(ulonglong *)(lVar36 + 0x28) = local_b0 | local_c0;
        *(ulonglong *)(lVar36 + 0x30) = uVar15;
        bVar26 = *pbVar16;
        if (bVar26 == 0x2d) {
          sVar10 = 0x80;
        }
        else if (bVar26 == 0x31) {
          sVar10 = 1;
        }
        else if (bVar26 == 0x32) {
          sVar10 = 0x100;
        }
        else {
          sVar10 = (short)(2 << (bVar26 - 0x35 & 0x1f));
        }
        *(ushort *)(lVar36 + 0x14) = uVar39 & sVar33 + sVar10;
        lVar36 = lVar38;
        goto LAB_1400a1f83;
      }
    }
LAB_1400a1cd1:
    pbVar24 = local_80;
    if (bVar26 != 0x32) goto LAB_1400a1f83;
    piVar40 = local_a8;
    if ((*(uint *)(local_80 + 4) & 1) == 0) {
      for (; bVar26 = *pbVar16, bVar26 - 0xac < 2; pbVar16 = *(byte **)(pbVar16 + 0x10)) {
      }
      if (bVar26 == 0xaf) {
        bVar26 = pbVar16[2];
      }
      if (((bVar26 - 0x98 < 3) || (bVar26 == 0x74)) ||
         (((bVar26 == 0xa6 && (((pbVar16[6] & 0x10) == 0 && (*(longlong *)(pbVar16 + 0x40) != 0))))
          && (((longlong)*(short *)(pbVar16 + 0x30) < 0 ||
              ((lVar38 = *(longlong *)(*(longlong *)(pbVar16 + 0x40) + 8), lVar38 == 0 ||
               ((*(byte *)(lVar38 + 8 + (longlong)*(short *)(pbVar16 + 0x30) * 0x18) & 0xf) != 0))))
             )))) {
        *local_80 = 0xa9;
        *(char **)(local_80 + 8) = "false";
        *(uint *)(local_80 + 4) = *(uint *)(local_80 + 4) | 0x20000000;
        *(undefined8 *)(lVar36 + 0x30) = 0;
        *(undefined2 *)(lVar36 + 0x14) = 0;
      }
    }
LAB_1400a1f87:
    bVar26 = *pbVar24;
  }
  else {
    bVar26 = *pbVar24;
    if (0x32 < bVar26) {
      if (bVar26 == 0x33) {
        pcVar18 = *(char **)(pbVar24 + 0x10);
        if (((*pcVar18 == -0x5a) && ((uVar31 & 1) == 0)) && (-1 < *(short *)(pcVar18 + 0x30))) {
          pcVar19 = FUN_14007fd20(local_70,pcVar18,0,(undefined8 *)0x0);
          pcVar21 = (char *)FUN_14001cfd0(uVar29,0x48);
          if (pcVar21 != (char *)0x0) {
            pcVar21[0] = '\0';
            pcVar21[1] = '\0';
            pcVar21[2] = '\0';
            pcVar21[3] = '\0';
            pcVar21[4] = '\0';
            pcVar21[5] = '\0';
            pcVar21[6] = '\0';
            pcVar21[7] = '\0';
            pcVar21[8] = '\0';
            pcVar21[9] = '\0';
            pcVar21[10] = '\0';
            pcVar21[0xb] = '\0';
            pcVar21[0xc] = '\0';
            pcVar21[0xd] = '\0';
            pcVar21[0xe] = '\0';
            pcVar21[0xf] = '\0';
            pcVar21[0x30] = '\0';
            pcVar21[0x31] = '\0';
            pcVar21[0x32] = '\0';
            pcVar21[0x33] = '\0';
            pcVar21[0x34] = '\0';
            pcVar21[0x35] = '\0';
            pcVar21[0x36] = '\0';
            pcVar21[0x37] = '\0';
            pcVar21[0x38] = '\0';
            pcVar21[0x39] = '\0';
            pcVar21[0x3a] = '\0';
            pcVar21[0x3b] = '\0';
            pcVar21[0x3c] = '\0';
            pcVar21[0x3d] = '\0';
            pcVar21[0x3e] = '\0';
            pcVar21[0x3f] = '\0';
            pcVar21[0x20] = '\0';
            pcVar21[0x21] = '\0';
            pcVar21[0x22] = '\0';
            pcVar21[0x23] = '\0';
            pcVar21[0x24] = '\0';
            pcVar21[0x25] = '\0';
            pcVar21[0x26] = '\0';
            pcVar21[0x27] = '\0';
            pcVar21[0x28] = '\0';
            pcVar21[0x29] = '\0';
            pcVar21[0x2a] = '\0';
            pcVar21[0x2b] = '\0';
            pcVar21[0x2c] = '\0';
            pcVar21[0x2d] = '\0';
            pcVar21[0x2e] = '\0';
            pcVar21[0x2f] = '\0';
            pcVar21[0x10] = '\0';
            pcVar21[0x11] = '\0';
            pcVar21[0x12] = '\0';
            pcVar21[0x13] = '\0';
            pcVar21[0x14] = '\0';
            pcVar21[0x15] = '\0';
            pcVar21[0x16] = '\0';
            pcVar21[0x17] = '\0';
            pcVar21[0x18] = '\0';
            pcVar21[0x19] = '\0';
            pcVar21[0x1a] = '\0';
            pcVar21[0x1b] = '\0';
            pcVar21[0x1c] = '\0';
            pcVar21[0x1d] = '\0';
            pcVar21[0x1e] = '\0';
            pcVar21[0x1f] = '\0';
            pcVar21[0x40] = '\0';
            pcVar21[0x41] = '\0';
            pcVar21[0x42] = '\0';
            pcVar21[0x43] = '\0';
            pcVar21[0x44] = '\0';
            pcVar21[0x45] = '\0';
            pcVar21[0x46] = '\0';
            pcVar21[0x47] = '\0';
            *pcVar21 = 'x';
            pcVar21[0x32] = -1;
            pcVar21[0x33] = -1;
            pcVar21[0x28] = '\x01';
            pcVar21[0x29] = '\0';
            pcVar21[0x2a] = '\0';
            pcVar21[0x2b] = '\0';
          }
          pcVar19 = (char *)FUN_14005c270((longlong *)local_78,0x36,pcVar19,pcVar21);
          iVar11 = FUN_1400a15c0(local_68,pcVar19,0x83);
          if (iVar11 != 0) {
            lVar38 = local_68[4];
            lVar17 = (longlong)iVar11 * 0x38;
            *(undefined8 *)(lVar38 + 0x28 + lVar17) = 0;
            *(undefined4 *)(lVar38 + 0x1c + lVar17) = *(undefined4 *)(pcVar18 + 0x2c);
            *(int *)(lVar38 + 0x20 + lVar17) = (int)*(short *)(pcVar18 + 0x30);
            *(undefined2 *)(lVar38 + 0x14 + lVar17) = 4;
            lVar20 = local_68[4];
            *(int *)(lVar20 + 0x18 + lVar17) = local_5c;
            *(undefined2 *)(lVar20 + 0x10 + lVar17) = *(undefined2 *)(lVar20 + 0x10 + local_88);
            pcVar18 = (char *)(lVar20 + 0x16 + local_88);
            *pcVar18 = *pcVar18 + '\x01';
            pbVar16 = (byte *)(lVar20 + 0x12 + local_88);
            *pbVar16 = *pbVar16 | 8;
            lVar36 = lVar20 + local_88;
            *(undefined8 *)(lVar38 + 0x30 + lVar17) = *(undefined8 *)(lVar20 + 0x30 + local_88);
          }
        }
        goto LAB_1400a1f87;
      }
      if (bVar26 != 0xab) goto LAB_1400a1f90;
      if ((char)local_68[2] != ',') goto LAB_1400a1f87;
      uVar14 = FUN_1400a3c10(local_78,(longlong)pbVar24,&local_c8,&local_9c,&local_b4);
      pcVar18 = local_c8;
      if ((int)uVar14 == 0) goto LAB_1400a1f87;
      pcVar19 = *(char **)(*(longlong *)(pbVar24 + 0x20) + 0x28);
      if (local_c8 == (char *)0x0) {
        pcVar21 = (char *)0x0;
      }
      else {
        pcVar21 = FUN_14007fd20(local_70,local_c8,0,(undefined8 *)0x0);
      }
      uVar31 = local_b4;
      if ((local_b4 != 0) && (*(char *)(*local_78 + 99) == '\0')) {
        *(byte *)(lVar36 + 0x13) = *(byte *)(lVar36 + 0x13) | 4;
        pbVar24 = *(byte **)(pcVar18 + 8);
        bVar26 = *pbVar24;
        if (bVar26 != 0) {
          lVar36 = 1;
          do {
            *pbVar24 = bVar26 & (~(&DAT_1400fd560)[bVar26] | 0xdf);
            *(undefined *)(*(longlong *)(pcVar21 + 8) + -1 + lVar36) = (&DAT_1400fd2b0)[bVar26];
            bVar26 = *(byte *)(*(longlong *)(pcVar18 + 8) + lVar36);
            pbVar24 = (byte *)(*(longlong *)(pcVar18 + 8) + lVar36);
            lVar36 = lVar36 + 1;
          } while (bVar26 != 0);
        }
      }
      if (*(char *)(local_70 + 99) == '\0') {
        lVar36 = *(longlong *)(pcVar21 + 8);
        if (lVar36 == 0) {
          uVar29 = 0;
        }
        else {
          uVar13 = FUN_1400d1d60(lVar36);
          uVar29 = (ulonglong)(uVar13 & 0x3fffffff);
        }
        bVar26 = *(byte *)(lVar36 + -1 + uVar29);
        if (uVar31 != 0) {
          if (bVar26 == 0x40) {
            local_9c = 0;
          }
          bVar26 = (&DAT_1400fd2b0)[bVar26];
        }
        *(byte *)(lVar36 + -1 + uVar29) = bVar26 + 1;
      }
      pcVar22 = "NOCASE";
      if (uVar31 == 0) {
        pcVar22 = "BINARY";
      }
      if (pcVar19 == (char *)0x0) {
        pcVar25 = (char *)0x0;
      }
      else {
        pcVar25 = FUN_14007fd20(local_70,pcVar19,0,(undefined8 *)0x0);
      }
      puVar23 = local_78;
      pcVar25 = (char *)FUN_140086120((longlong *)local_78,(undefined8 *)pcVar25,
                                      (undefined8 *)pcVar22);
      pcVar18 = (char *)FUN_14005c270((longlong *)puVar23,0x39,pcVar25,pcVar18);
      plVar6 = local_68;
      pbVar24 = local_80;
      if (pcVar18 != (char *)0x0) {
        *(uint *)(pcVar18 + 4) = *(uint *)(pcVar18 + 4) | *(uint *)(local_80 + 4) & 1;
        *(undefined4 *)(pcVar18 + 0x34) = *(undefined4 *)(local_80 + 0x34);
      }
      iVar11 = FUN_1400a15c0(local_68,pcVar18,0x103);
      FUN_1400a1890(local_90,plVar6,iVar11);
      if (pcVar19 == (char *)0x0) {
        pcVar18 = (char *)0x0;
      }
      else {
        pcVar18 = FUN_14007fd20(local_70,pcVar19,0,(undefined8 *)0x0);
      }
      puVar23 = local_78;
      pcVar18 = (char *)FUN_140086120((longlong *)local_78,(undefined8 *)pcVar18,
                                      (undefined8 *)pcVar22);
      pcVar18 = (char *)FUN_14005c270((longlong *)puVar23,0x38,pcVar18,pcVar21);
      plVar6 = local_68;
      if (pcVar18 != (char *)0x0) {
        *(uint *)(pcVar18 + 4) = *(uint *)(pcVar18 + 4) | *(uint *)(pbVar24 + 4) & 1;
        *(undefined4 *)(pcVar18 + 0x34) = *(undefined4 *)(pbVar24 + 0x34);
      }
      iVar30 = FUN_1400a15c0(local_68,pcVar18,0x103);
      FUN_1400a1890(local_90,plVar6,iVar30);
      lVar38 = plVar6[4];
      lVar36 = lVar38 + local_88;
      if (local_9c != 0) {
        *(int *)(lVar38 + 0x18 + (longlong)iVar11 * 0x38) = local_5c;
        uVar2 = *(undefined2 *)(lVar36 + 0x10);
        *(undefined2 *)(lVar38 + 0x10 + (longlong)iVar11 * 0x38) = uVar2;
        cVar34 = *(char *)(lVar36 + 0x16);
        *(int *)(lVar38 + 0x18 + (longlong)iVar30 * 0x38) = local_5c;
        *(undefined2 *)(lVar38 + 0x10 + (longlong)iVar30 * 0x38) = uVar2;
        *(char *)(lVar36 + 0x16) = cVar34 + '\x02';
      }
LAB_1400a1f83:
      piVar40 = local_a8;
      goto LAB_1400a1f87;
    }
    if (bVar26 == 0x2b) {
      FUN_1400a3200(local_90,local_68,local_5c);
      lVar36 = plVar6[4] + local_88;
      goto LAB_1400a1f87;
    }
    if (bVar26 == 0x30) {
      if ((char)local_68[2] == ',') {
        lVar36 = *(longlong *)(pbVar24 + 0x20);
        if (*(char **)(pbVar24 + 0x10) == (char *)0x0) {
          pcVar18 = (char *)0x0;
        }
        else {
          pcVar18 = FUN_14007fd20(local_70,*(char **)(pbVar24 + 0x10),0,(undefined8 *)0x0);
        }
        plVar6 = local_68;
        pcVar19 = *(char **)(lVar36 + 8);
        if (pcVar19 == (char *)0x0) {
          pcVar19 = (char *)0x0;
        }
        else {
          pcVar19 = FUN_14007fd20(local_70,pcVar19,0,(undefined8 *)0x0);
        }
        pcVar18 = (char *)FUN_14005c270((longlong *)local_78,0x39,pcVar18,pcVar19);
        if (pcVar18 != (char *)0x0) {
          *(uint *)(pcVar18 + 4) = *(uint *)(pcVar18 + 4) | *(uint *)(pbVar24 + 4) & 1;
          *(undefined4 *)(pcVar18 + 0x34) = *(undefined4 *)(pbVar24 + 0x34);
        }
        iVar11 = FUN_1400a15c0(plVar6,pcVar18,3);
        FUN_1400a1890(local_90,plVar6,iVar11);
        lVar38 = plVar6[4];
        *(int *)(lVar38 + 0x18 + (longlong)iVar11 * 0x38) = local_5c;
        *(undefined2 *)(lVar38 + 0x10 + (longlong)iVar11 * 0x38) =
             *(undefined2 *)(lVar38 + 0x10 + local_88);
        pcVar18 = (char *)(lVar38 + 0x16 + local_88);
        *pcVar18 = *pcVar18 + '\x01';
        if (*(char **)(pbVar24 + 0x10) == (char *)0x0) {
          pcVar18 = (char *)0x0;
        }
        else {
          pcVar18 = FUN_14007fd20(local_70,*(char **)(pbVar24 + 0x10),0,(undefined8 *)0x0);
        }
        pcVar19 = *(char **)(lVar36 + 0x28);
        if (pcVar19 == (char *)0x0) {
          pcVar19 = (char *)0x0;
        }
        else {
          pcVar19 = FUN_14007fd20(local_70,pcVar19,0,(undefined8 *)0x0);
        }
        pcVar18 = (char *)FUN_14005c270((longlong *)local_78,0x37,pcVar18,pcVar19);
        if (pcVar18 != (char *)0x0) {
          *(uint *)(pcVar18 + 4) = *(uint *)(pcVar18 + 4) | *(uint *)(pbVar24 + 4) & 1;
          *(undefined4 *)(pcVar18 + 0x34) = *(undefined4 *)(pbVar24 + 0x34);
        }
        iVar11 = FUN_1400a15c0(plVar6,pcVar18,3);
        FUN_1400a1890(local_90,plVar6,iVar11);
        lVar38 = plVar6[4];
        lVar36 = lVar38 + local_88;
        *(int *)(lVar38 + 0x18 + (longlong)iVar11 * 0x38) = local_5c;
        *(undefined2 *)(lVar38 + 0x10 + (longlong)iVar11 * 0x38) =
             *(undefined2 *)(lVar38 + 0x10 + local_88);
        pcVar18 = (char *)(lVar38 + 0x16 + local_88);
        *pcVar18 = *pcVar18 + '\x01';
      }
      goto LAB_1400a1f87;
    }
  }
LAB_1400a1f90:
  iVar11 = local_5c;
  plVar6 = local_68;
  pbVar16 = local_80;
  if (bVar26 == 0x35) {
LAB_1400a1faa:
    pcVar18 = *(char **)(pbVar24 + 0x10);
    cVar34 = *pcVar18;
    if (cVar34 == -0x51) {
      cVar34 = pcVar18[2];
    }
    pcVar19 = pcVar18;
    if (cVar34 == -0x50) {
LAB_1400a1fdb:
      iVar30 = **(int **)(pcVar19 + 0x20);
      if (1 < iVar30) {
        pcVar19 = *(char **)(pbVar24 + 0x18);
        cVar34 = *pcVar19;
        if (cVar34 == -0x51) {
          cVar34 = pcVar19[2];
        }
        pcVar21 = pcVar19;
        if (cVar34 != -0x50) {
          if (cVar34 != -0x77) goto LAB_1400a20d6;
          pcVar21 = *(char **)(pcVar19 + 0x20);
        }
        if (((**(int **)(pcVar21 + 0x20) == iVar30) &&
            (((pcVar18[5] & 8U) == 0 || ((pcVar19[5] & 8U) == 0)))) && ((char)local_68[2] == ',')) {
          iVar11 = 0;
          do {
            puVar23 = local_78;
            pcVar18 = FUN_1400a4220((longlong *)local_78,*(char **)(pbVar24 + 0x10),iVar11,iVar30);
            pcVar19 = FUN_1400a4220((longlong *)puVar23,*(char **)(pbVar24 + 0x18),iVar11,iVar30);
            pcVar18 = (char *)FUN_14005c270((longlong *)puVar23,*pbVar24,pcVar18,pcVar19);
            plVar6 = local_68;
            if (pcVar18 != (char *)0x0) {
              *(uint *)(pcVar18 + 4) = *(uint *)(pcVar18 + 4) | *(uint *)(pbVar24 + 4) & 1;
              *(undefined4 *)(pcVar18 + 0x34) = *(undefined4 *)(pbVar24 + 0x34);
            }
            iVar12 = FUN_1400a15c0(local_68,pcVar18,1);
            FUN_1400a1890(local_90,plVar6,iVar12);
            iVar11 = iVar11 + 1;
          } while (iVar30 != iVar11);
          lVar36 = local_68[4];
          puVar1 = (ushort *)(lVar36 + 0x12 + local_88);
          *puVar1 = *puVar1 | 6;
          *(undefined2 *)(lVar36 + 0x14 + local_88) = 0;
          goto LAB_1400a2746;
        }
      }
    }
    else if (cVar34 == -0x77) {
      pcVar19 = *(char **)(pcVar18 + 0x20);
      goto LAB_1400a1fdb;
    }
LAB_1400a20d6:
    if (bVar26 == 0x31) {
LAB_1400a20de:
      if (((((*(int *)(lVar36 + 0x24) == 0) &&
            (pcVar18 = *(char **)(pbVar24 + 0x10), *pcVar18 == -0x50)) && ((pbVar24[5] & 8) != 0))
          && ((*(longlong *)(*(longlong *)(pbVar24 + 0x20) + 0x50) == 0 &&
              (*(longlong *)(*(longlong *)(pbVar24 + 0x20) + 0x70) == 0)))) &&
         ((char)local_68[2] == ',')) {
        cVar34 = -0x50;
        iVar30 = 1;
LAB_1400a228a:
        if (cVar34 == -0x50) {
LAB_1400a22a2:
          iVar12 = **(int **)(pcVar18 + 0x20);
        }
        else {
          iVar12 = 1;
          if (cVar34 == -0x77) {
            pcVar18 = *(char **)(pcVar18 + 0x20);
            goto LAB_1400a22a2;
          }
        }
        if (iVar30 + -1 < iVar12) {
          iVar12 = FUN_1400a15c0(plVar6,(char *)pbVar16,2);
          lVar38 = (longlong)iVar12 * 0x38;
          *(int *)(plVar6[4] + 0x24 + lVar38) = iVar30;
          FUN_1400a1890(local_90,plVar6,iVar12);
          lVar36 = plVar6[4];
          *(int *)(lVar36 + 0x18 + lVar38) = iVar11;
          *(undefined2 *)(lVar36 + 0x10 + lVar38) = *(undefined2 *)(lVar36 + 0x10 + local_88);
          pcVar18 = (char *)(lVar36 + 0x16 + local_88);
          *pcVar18 = *pcVar18 + '\x01';
          pcVar18 = *(char **)(pbVar16 + 0x10);
          cVar34 = *pcVar18;
          iVar30 = iVar30 + 1;
          if (cVar34 == -0x51) {
            cVar34 = pcVar18[2];
          }
          goto LAB_1400a228a;
        }
        goto LAB_1400a2746;
      }
    }
  }
  else {
    if (bVar26 == 0x31) goto LAB_1400a20de;
    if (bVar26 == 0x2d) goto LAB_1400a1faa;
  }
  if ((char)local_68[2] != ',') goto LAB_1400a2746;
  if ((bVar26 - 0x33 < 2) || (bVar26 == 0xaa)) {
    pcVar18 = *(char **)(local_80 + 0x10);
    pcVar19 = *(char **)(local_80 + 0x18);
    uVar31 = 0;
    if ((*pcVar18 == -0x5a) && (*(longlong *)(pcVar18 + 0x40) != 0)) {
      uVar31 = (uint)(*(char *)(*(longlong *)(pcVar18 + 0x40) + 0x3f) == '\x01');
    }
    pcVar21 = pcVar18;
    if (pcVar19 == (char *)0x0) {
      pcVar19 = (char *)0x0;
    }
    else if (((*pcVar19 == -0x5a) && (*(longlong *)(pcVar19 + 0x40) != 0)) &&
            (*(char *)(*(longlong *)(pcVar19 + 0x40) + 0x3f) == '\x01')) {
      uVar31 = uVar31 + 1;
      pcVar21 = pcVar19;
      pcVar19 = pcVar18;
    }
    if (bVar26 == 0xaa) {
      uVar37 = 0x45;
    }
    else if (bVar26 == 0x34) {
      uVar37 = 0x44;
    }
    else if (bVar26 == 0x33) {
      uVar37 = 0x46;
    }
    else {
      uVar37 = 0;
    }
    if (uVar31 == 0) goto LAB_1400a2746;
  }
  else {
    if (((bVar26 != 0xab) || (piVar41 = *(int **)(local_80 + 0x20), piVar41 == (int *)0x0)) ||
       (*piVar41 != 2)) goto LAB_1400a2746;
    pcVar21 = *(char **)(piVar41 + 10);
    if (((*pcVar21 == -0x5a) && (*(longlong *)(pcVar21 + 0x40) != 0)) &&
       (*(char *)(*(longlong *)(pcVar21 + 0x40) + 0x3f) == '\x01')) {
      lVar36 = *(longlong *)(local_80 + 8);
      lVar38 = 0;
      ppuVar28 = &PTR_s_match_140105b70;
      do {
        bVar26 = *(byte *)(lVar36 + lVar38);
        if (bVar26 == "match"[lVar38]) {
          if ((ulonglong)bVar26 == 0) goto LAB_1400a26c0;
        }
        else if ((&DAT_1400fd2b0)[bVar26] != (&DAT_1400fd2b0)[(byte)"match"[lVar38]])
        goto code_r0x0001400a22db;
        lVar38 = lVar38 + 1;
      } while( true );
    }
LAB_1400a26d3:
    pcVar21 = *(char **)(piVar41 + 2);
    if (((*pcVar21 != -0x5a) || (lVar36 = *(longlong *)(pcVar21 + 0x40), lVar36 == 0)) ||
       (*(char *)(lVar36 + 0x3f) != '\x01')) goto LAB_1400a2746;
    puVar23 = (ulonglong *)(lVar36 + 0x50);
    do {
      puVar4 = (ulonglong *)*puVar23;
      puVar23 = puVar4 + 5;
    } while (*puVar4 != local_70);
    pcVar5 = *(code **)(*(longlong *)puVar4[2] + 0x90);
    if ((pcVar5 == (code *)0x0) ||
       (iVar11 = (*pcVar5)((longlong *)puVar4[2],2,*(undefined8 *)(local_80 + 8),&local_98,local_d0)
       , iVar11 < 0x96)) goto LAB_1400a2746;
    uVar37 = (undefined1)iVar11;
    pcVar19 = *(char **)(piVar41 + 10);
    uVar31 = 1;
  }
LAB_1400a2306:
  uVar31 = uVar31 + 1;
  do {
    pcVar18 = pcVar21;
    if (pcVar19 == (char *)0x0) {
      uVar29 = 0;
      if (pcVar18 != (char *)0x0) goto LAB_1400a23d8;
LAB_1400a23e8:
      if (pcVar19 == (char *)0x0) {
        pcVar21 = (char *)0x0;
      }
      else {
        pcVar21 = FUN_14007fd20(local_70,pcVar19,0,(undefined8 *)0x0);
      }
      pcVar22 = (char *)FUN_14001cfd0(*local_78,0x48);
      if (pcVar22 == (char *)0x0) {
        if (pcVar21 != (char *)0x0) {
          FUN_14004fd70(*local_78,pcVar21);
        }
      }
      else {
        pcVar22[0] = '\0';
        pcVar22[1] = '\0';
        pcVar22[2] = '\0';
        pcVar22[3] = '\0';
        pcVar22[4] = '\0';
        pcVar22[5] = '\0';
        pcVar22[6] = '\0';
        pcVar22[7] = '\0';
        pcVar22[8] = '\0';
        pcVar22[9] = '\0';
        pcVar22[10] = '\0';
        pcVar22[0xb] = '\0';
        pcVar22[0xc] = '\0';
        pcVar22[0xd] = '\0';
        pcVar22[0xe] = '\0';
        pcVar22[0xf] = '\0';
        pcVar22[0x30] = '\0';
        pcVar22[0x31] = '\0';
        pcVar22[0x32] = '\0';
        pcVar22[0x33] = '\0';
        pcVar22[0x34] = '\0';
        pcVar22[0x35] = '\0';
        pcVar22[0x36] = '\0';
        pcVar22[0x37] = '\0';
        pcVar22[0x38] = '\0';
        pcVar22[0x39] = '\0';
        pcVar22[0x3a] = '\0';
        pcVar22[0x3b] = '\0';
        pcVar22[0x3c] = '\0';
        pcVar22[0x3d] = '\0';
        pcVar22[0x3e] = '\0';
        pcVar22[0x3f] = '\0';
        pcVar22[0x20] = '\0';
        pcVar22[0x21] = '\0';
        pcVar22[0x22] = '\0';
        pcVar22[0x23] = '\0';
        pcVar22[0x24] = '\0';
        pcVar22[0x25] = '\0';
        pcVar22[0x26] = '\0';
        pcVar22[0x27] = '\0';
        pcVar22[0x28] = '\0';
        pcVar22[0x29] = '\0';
        pcVar22[0x2a] = '\0';
        pcVar22[0x2b] = '\0';
        pcVar22[0x2c] = '\0';
        pcVar22[0x2d] = '\0';
        pcVar22[0x2e] = '\0';
        pcVar22[0x2f] = '\0';
        pcVar22[0x10] = '\0';
        pcVar22[0x11] = '\0';
        pcVar22[0x12] = '\0';
        pcVar22[0x13] = '\0';
        pcVar22[0x14] = '\0';
        pcVar22[0x15] = '\0';
        pcVar22[0x16] = '\0';
        pcVar22[0x17] = '\0';
        pcVar22[0x18] = '\0';
        pcVar22[0x19] = '\0';
        pcVar22[0x1a] = '\0';
        pcVar22[0x1b] = '\0';
        pcVar22[0x1c] = '\0';
        pcVar22[0x1d] = '\0';
        pcVar22[0x1e] = '\0';
        pcVar22[0x1f] = '\0';
        pcVar22[0x40] = '\0';
        pcVar22[0x41] = '\0';
        pcVar22[0x42] = '\0';
        pcVar22[0x43] = '\0';
        pcVar22[0x44] = '\0';
        pcVar22[0x45] = '\0';
        pcVar22[0x46] = '\0';
        pcVar22[0x47] = '\0';
        *pcVar22 = '.';
        pcVar22[0x32] = -1;
        pcVar22[0x33] = -1;
        if (pcVar21 != (char *)0x0) {
          *(char **)(pcVar22 + 0x18) = pcVar21;
          *(uint *)(pcVar22 + 4) = *(uint *)(pcVar21 + 4) & 0x200104;
        }
        FUN_1400bf660((longlong)pcVar22);
        if (*(int *)(*local_78 + 0x94) < *(int *)(pcVar22 + 0x28)) {
          FUN_1400117e0((longlong *)local_78);
        }
        if ((local_80[4] & 1) != 0) {
          pcVar22[4] = pcVar22[4] | 1;
          *(undefined4 *)(pcVar22 + 0x34) = *(undefined4 *)(local_80 + 0x34);
        }
      }
      plVar6 = local_68;
      iVar11 = FUN_1400a15c0(local_68,pcVar22,3);
      lVar36 = plVar6[4];
      lVar20 = (longlong)iVar11 * 0x38;
      *(ulonglong *)(lVar36 + 0x28 + lVar20) = uVar29;
      *(undefined4 *)(lVar36 + 0x1c + lVar20) = *(undefined4 *)(pcVar18 + 0x2c);
      *(int *)(lVar36 + 0x20 + lVar20) = (int)*(short *)(pcVar18 + 0x30);
      *(undefined2 *)(lVar36 + 0x14 + lVar20) = 0x40;
      *(undefined1 *)(lVar36 + 0x17 + lVar20) = uVar37;
      lVar38 = plVar6[4];
      *(int *)(lVar38 + 0x18 + lVar20) = local_5c;
      *(undefined2 *)(lVar38 + 0x10 + lVar20) = *(undefined2 *)(lVar38 + 0x10 + local_88);
      pcVar21 = (char *)(lVar38 + 0x16 + local_88);
      *pcVar21 = *pcVar21 + '\x01';
      pbVar24 = (byte *)(lVar38 + 0x12 + local_88);
      *pbVar24 = *pbVar24 | 8;
      *(undefined8 *)(lVar36 + 0x30 + lVar20) = *(undefined8 *)(lVar38 + 0x30 + local_88);
      piVar40 = local_a8;
    }
    else {
      uVar29 = FUN_1400a2d90(piVar40,pcVar19);
      if (pcVar18 == (char *)0x0) goto LAB_1400a23e8;
LAB_1400a23d8:
      uVar15 = FUN_1400a2d90(piVar40,pcVar18);
      if ((uVar15 & uVar29) == 0) goto LAB_1400a23e8;
    }
    uVar31 = uVar31 - 1;
    pcVar21 = pcVar19;
    pcVar19 = pcVar18;
  } while (1 < uVar31);
LAB_1400a2746:
  puVar23 = (ulonglong *)(local_68[4] + 0x28 + local_88);
  *puVar23 = *puVar23 | local_c0;
  return;
code_r0x0001400a22db:
  lVar38 = 0;
  ppuVar28 = &PTR_DAT_140105b80;
  do {
    bVar26 = *(byte *)(lVar36 + lVar38);
    if (bVar26 == (&DAT_140105bb0)[lVar38]) {
      if ((ulonglong)bVar26 == 0) goto LAB_1400a26c0;
    }
    else if ((&DAT_1400fd2b0)[bVar26] != (&DAT_1400fd2b0)[(byte)(&DAT_140105bb0)[lVar38]]) break;
    lVar38 = lVar38 + 1;
  } while( true );
  lVar38 = 0;
  ppuVar28 = &PTR_DAT_140105b90;
  do {
    bVar26 = *(byte *)(lVar36 + lVar38);
    if (bVar26 == (&DAT_140105bb5)[lVar38]) {
      if ((ulonglong)bVar26 == 0) goto LAB_1400a26c0;
    }
    else if ((&DAT_1400fd2b0)[bVar26] != (&DAT_1400fd2b0)[(byte)(&DAT_140105bb5)[lVar38]]) break;
    lVar38 = lVar38 + 1;
  } while( true );
  lVar38 = 0;
  ppuVar28 = &PTR_s_regexp_140105ba0;
  do {
    bVar26 = *(byte *)(lVar36 + lVar38);
    if (bVar26 == "regexp"[lVar38]) {
      if ((ulonglong)bVar26 == 0) break;
    }
    else if ((&DAT_1400fd2b0)[bVar26] != (&DAT_1400fd2b0)[(byte)"regexp"[lVar38]])
    goto LAB_1400a26d3;
    lVar38 = lVar38 + 1;
  } while( true );
LAB_1400a26c0:
  uVar37 = *(undefined1 *)(ppuVar28 + 1);
  pcVar19 = *(char **)(piVar41 + 2);
  uVar31 = 1;
  goto LAB_1400a2306;
}

