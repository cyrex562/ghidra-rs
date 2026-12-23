
/* WARNING: Removing unreachable block (ram,0x0001400b9e46) */
/* WARNING: Removing unreachable block (ram,0x0001400b9e60) */

void FUN_1400b9bf0(longlong *param_1,int param_2,longlong param_3)

{
  ushort uVar1;
  ushort uVar2;
  ushort uVar3;
  ushort uVar4;
  ushort uVar5;
  ushort uVar6;
  ushort uVar7;
  longlong *plVar8;
  int *piVar9;
  bool bVar10;
  char *pcVar11;
  int iVar12;
  ulonglong uVar13;
  ushort *puVar14;
  short sVar15;
  uint uVar16;
  longlong lVar17;
  longlong lVar18;
  char *pcVar19;
  ulonglong uVar20;
  byte *pbVar21;
  longlong lVar22;
  short sVar23;
  ulonglong uVar24;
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
  short sVar37;
  short sVar38;
  short sVar39;
  undefined1 local_d0 [8];
  code *local_c8;
  undefined1 local_c0 [16];
  undefined2 local_ac;
  longlong local_a8;
  longlong local_a0;
  ulonglong local_98;
  uint local_8c;
  
  FUN_140082060((longlong *)param_1[2],param_3,param_2);
  if ((*(byte *)(param_3 + 0x30) & 0x40) != 0) {
    plVar8 = (longlong *)param_1[2];
    if (*(char *)(*plVar8 + 99) == '\0') {
      pcVar11 = (char *)(plVar8[0x12] + (longlong)(int)plVar8[0x13] * 0x18 + -0x18);
    }
    else {
      pcVar11 = &DAT_14011eb68;
    }
    if (*pcVar11 == ']') {
      pcVar11[0xc] = '\x01';
      pcVar11[0xd] = '\0';
      pcVar11[0xe] = '\0';
      pcVar11[0xf] = '\0';
    }
    else if ((*pcVar11 == '^') && (pcVar11 = *(char **)(pcVar11 + 0x10), *pcVar11 != '\0')) {
      iVar12 = 0;
      lVar17 = 0x12;
      pcVar19 = pcVar11;
      do {
        uVar1 = *(ushort *)(*(longlong *)(param_3 + 8) + lVar17);
        if ((uVar1 & 0x20) == 0) {
          if ((uVar1 & 0x40) != 0) {
            *pcVar19 = '@';
          }
          iVar12 = iVar12 + 1;
        }
        pcVar19 = pcVar11 + iVar12;
        lVar17 = lVar17 + 0x18;
      } while (pcVar11[iVar12] != '\0');
    }
  }
  uVar1 = *(ushort *)(param_3 + 0x36);
  lVar17 = (longlong)(short)uVar1;
  if (0 < lVar17) {
    lVar18 = *(longlong *)(param_3 + 8);
    if (uVar1 < 8) {
      uVar24 = 0;
    }
    else {
      uVar16 = (int)(short)uVar1 & 0x7ff8;
      uVar24 = (ulonglong)uVar16;
      local_a0 = (ulonglong)((short)uVar1 * 8 & 0x3ffc0) * 3;
      lVar22 = 0;
      do {
        uVar7 = *(ushort *)(lVar18 + 0x12 + lVar22);
        uVar2 = *(ushort *)(lVar18 + 0x2a + lVar22);
        uVar3 = *(ushort *)(lVar18 + 0x42 + lVar22);
        uVar4 = *(ushort *)(lVar18 + 0x5a + lVar22);
        uVar5 = *(ushort *)(lVar18 + 0x72 + lVar22);
        uVar6 = *(ushort *)(lVar18 + 0xba + lVar22);
        local_8c = (uint)uVar6;
        bVar10 = (uVar4 & 0x60) != 0;
        if ((uVar7 & 0x60) != 0) {
          *(ushort *)(lVar18 + 0x12 + lVar22) = uVar7 | 0x80;
        }
        if ((uVar2 & 0x60) != 0) {
          *(ushort *)(lVar18 + 0x2a + lVar22) = uVar2 | 0x80;
        }
        if ((uVar3 & 0x60) != 0) {
          *(ushort *)(lVar18 + 0x42 + lVar22) = uVar3 | 0x80;
        }
        if (bVar10) {
          *(ushort *)(lVar18 + 0x5a + lVar22) = uVar4 | 0x80;
        }
        if ((uVar5 & 0x60) != 0) {
          *(ushort *)(lVar18 + 0x72 + lVar22) = uVar5 | 0x80;
        }
        if (bVar10) {
          *(ushort *)(lVar18 + 0xba + lVar22) = uVar6 | 0x80;
        }
        lVar22 = lVar22 + 0xc0;
      } while (local_a0 != lVar22);
      local_98 = uVar24;
      if (uVar16 == (int)(short)uVar1) goto LAB_1400b9ea2;
    }
    puVar14 = (ushort *)(lVar18 + uVar24 * 0x18 + 0x12);
    lVar18 = lVar17 - uVar24;
    do {
      if ((*puVar14 & 0x60) != 0) {
        *puVar14 = *puVar14 | 0x80;
      }
      puVar14 = puVar14 + 0xc;
      lVar18 = lVar18 + -1;
    } while (lVar18 != 0);
  }
LAB_1400b9ea2:
  local_c8 = FUN_1400bdcd0;
  local_c0 = (undefined1  [16])0x0;
  *(int *)(param_1 + 8) = -param_2;
  local_a8 = param_3;
  do {
    if ((short)lVar17 < 1) goto LAB_1400ba2a6;
    uVar24 = 0;
    bVar10 = false;
    lVar18 = 0;
    do {
      uVar1 = *(ushort *)(*(longlong *)(param_3 + 8) + 0x12 + uVar24 * 0x18);
      lVar22 = lVar18;
      if ((char)uVar1 < '\0') {
        lVar22 = *(longlong *)(param_3 + 8) + uVar24 * 0x18;
        *(ushort *)(lVar22 + 0x12) = uVar1 | 0x100;
        local_ac = 0;
        uVar7 = *(ushort *)(lVar22 + 0x10);
        if ((((uVar7 == 0) || (*(char *)(param_3 + 0x3f) != '\0')) ||
            (piVar9 = *(int **)(param_3 + 0x50), piVar9 == (int *)0x0)) ||
           ((*piVar9 < (int)(uint)uVar7 || (*(longlong *)(piVar9 + (ulonglong)uVar7 * 8 + -6) == 0))
           )) {
          *(ushort *)(lVar22 + 0x12) = uVar1 & 0xfeff;
        }
        else {
          FUN_14007c080((longlong)local_d0,*(longlong *)(piVar9 + (ulonglong)uVar7 * 8 + -6));
          *(ushort *)(lVar22 + 0x12) = *(ushort *)(lVar22 + 0x12) & 0xfeff;
          if ((char)local_ac < '\0') goto LAB_1400b9f23;
        }
        sVar23 = (short)uVar24;
        if ((sVar23 < 0) || ((*(uint *)(param_3 + 0x30) & 0x20) == 0)) {
          sVar15 = sVar23;
        }
        else {
          lVar17 = *(longlong *)(param_3 + 8);
          if (sVar23 == 0) {
            sVar15 = 0;
          }
          else {
            if (uVar24 < 4) {
              uVar13 = 0;
              sVar15 = 0;
            }
            else {
              if (uVar24 < 0x10) {
                sVar15 = 0;
                uVar20 = 0;
              }
              else {
                uVar13 = uVar24 & 0x7fffffffffff7ff0;
                puVar14 = (ushort *)(lVar17 + 0x17a);
                sVar15 = 0;
                sVar25 = 0;
                sVar26 = 0;
                sVar27 = 0;
                sVar28 = 0;
                sVar29 = 0;
                sVar30 = 0;
                sVar31 = 0;
                sVar32 = 0;
                sVar33 = 0;
                sVar34 = 0;
                sVar35 = 0;
                sVar36 = 0;
                sVar37 = 0;
                sVar38 = 0;
                sVar39 = 0;
                uVar20 = uVar13;
                do {
                  sVar32 = sVar32 + ((puVar14[-0xb4] ^ 0xffff) >> 5 & 1);
                  sVar33 = sVar33 + ((puVar14[-0xa8] ^ 0xffff) >> 5 & 1);
                  sVar34 = sVar34 + ((puVar14[-0x9c] ^ 0xffff) >> 5 & 1);
                  sVar35 = sVar35 + ((puVar14[-0x90] ^ 0xffff) >> 5 & 1);
                  sVar36 = sVar36 + ((puVar14[-0x84] ^ 0xffff) >> 5 & 1);
                  sVar37 = sVar37 + ((puVar14[-0x78] ^ 0xffff) >> 5 & 1);
                  sVar38 = sVar38 + ((puVar14[-0x6c] ^ 0xffff) >> 5 & 1);
                  sVar39 = sVar39 + ((puVar14[-0x60] ^ 0xffff) >> 5 & 1);
                  sVar15 = sVar15 + ((puVar14[-0x54] ^ 0xffff) >> 5 & 1);
                  sVar25 = sVar25 + ((puVar14[-0x48] ^ 0xffff) >> 5 & 1);
                  sVar26 = sVar26 + ((puVar14[-0x3c] ^ 0xffff) >> 5 & 1);
                  sVar27 = sVar27 + ((puVar14[-0x30] ^ 0xffff) >> 5 & 1);
                  sVar28 = sVar28 + ((puVar14[-0x24] ^ 0xffff) >> 5 & 1);
                  sVar29 = sVar29 + ((puVar14[-0x18] ^ 0xffff) >> 5 & 1);
                  sVar30 = sVar30 + ((puVar14[-0xc] ^ 0xffff) >> 5 & 1);
                  sVar31 = sVar31 + ((*puVar14 ^ 0xffff) >> 5 & 1);
                  puVar14 = puVar14 + 0xc0;
                  uVar20 = uVar20 - 0x10;
                } while (uVar20 != 0);
                sVar15 = sVar31 + sVar39 + sVar27 + sVar35 + sVar29 + sVar37 + sVar25 + sVar33 +
                         sVar30 + sVar38 + sVar26 + sVar34 + sVar28 + sVar36 + sVar15 + sVar32;
                if (uVar24 == uVar13) goto LAB_1400ba24d;
                uVar20 = uVar13;
                if ((uVar24 & 0xc) == 0) goto LAB_1400ba218;
              }
              uVar13 = uVar24 & 0x7fffffffffff7ffc;
              sVar25 = 0;
              sVar26 = 0;
              sVar27 = 0;
              puVar14 = (ushort *)(lVar17 + uVar20 * 0x18 + 0x5a);
              do {
                sVar15 = sVar15 + ((puVar14[-0x24] ^ 0xffff) >> 5 & 1);
                sVar25 = sVar25 + ((puVar14[-0x18] ^ 0xffff) >> 5 & 1);
                sVar26 = sVar26 + ((puVar14[-0xc] ^ 0xffff) >> 5 & 1);
                sVar27 = sVar27 + ((*puVar14 ^ 0xffff) >> 5 & 1);
                uVar20 = uVar20 + 4;
                puVar14 = puVar14 + 0x30;
              } while (uVar13 != uVar20);
              sVar15 = sVar27 + sVar25 + sVar26 + sVar15;
              if (uVar24 == uVar13) goto LAB_1400ba24d;
            }
LAB_1400ba218:
            pbVar21 = (byte *)(lVar17 + uVar13 * 0x18 + 0x12);
            do {
              sVar15 = sVar15 + (ushort)((*pbVar21 & 0x20) == 0);
              uVar13 = uVar13 + 1;
              pbVar21 = pbVar21 + 0x18;
            } while (uVar24 != uVar13);
          }
LAB_1400ba24d:
          if ((*(byte *)(lVar17 + 0x12 + ((longlong)(uVar24 << 0x10) >> 0x10) * 0x18) & 0x20) != 0)
          {
            sVar15 = (sVar23 - sVar15) + *(short *)(param_3 + 0x38);
          }
        }
        FUN_140077480(param_1,param_3,lVar22,sVar15 + param_2);
        *(byte *)(lVar22 + 0x12) = *(byte *)(lVar22 + 0x12) & 0x7f;
        bVar10 = true;
        lVar22 = lVar18;
      }
LAB_1400b9f23:
      uVar24 = uVar24 + 1;
      lVar17 = (longlong)*(short *)(param_3 + 0x36);
      lVar18 = lVar22;
    } while ((longlong)uVar24 < lVar17);
  } while ((lVar22 != 0) && (bVar10));
  if (lVar22 != 0) {
    FUN_1400117e0(param_1);
  }
LAB_1400ba2a6:
  *(undefined4 *)(param_1 + 8) = 0;
  return;
}

