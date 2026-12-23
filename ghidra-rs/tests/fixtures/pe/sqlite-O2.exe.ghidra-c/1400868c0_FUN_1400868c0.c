
undefined8 FUN_1400868c0(longlong *param_1,longlong param_2)

{
  byte bVar1;
  undefined1 uVar2;
  uint uVar3;
  bool bVar4;
  char cVar5;
  undefined8 uVar6;
  byte *pbVar7;
  undefined8 *puVar8;
  undefined7 extraout_var;
  undefined7 extraout_var_00;
  undefined7 extraout_var_01;
  byte *pbVar9;
  longlong lVar10;
  uint *puVar11;
  int iVar12;
  int iVar13;
  longlong lVar14;
  int *piVar15;
  ulonglong uVar16;
  longlong lVar17;
  ulonglong uVar18;
  ulonglong uVar19;
  byte *pbVar20;
  int iVar21;
  uint *puVar22;
  int *piVar23;
  longlong lVar24;
  longlong *local_118;
  code *local_110;
  undefined8 local_108;
  undefined8 uStack_100;
  longlong **local_f0;
  longlong *local_e8;
  undefined8 local_e0;
  int *local_d8;
  undefined8 local_d0;
  undefined8 uStack_c8;
  undefined8 local_c0;
  undefined8 uStack_b8;
  uint *local_b0;
  int *local_a8;
  int *local_a0;
  longlong local_98;
  longlong *local_90;
  uint *local_88;
  int *local_80;
  longlong local_78;
  byte *local_70;
  int local_64;
  int local_60;
  undefined1 local_59;
  
  puVar22 = *(uint **)(param_2 + 0x48);
  if (puVar22 == (uint *)0x0) {
    return 0;
  }
  local_78 = *param_1;
  uVar3 = *puVar22;
  uVar19 = (ulonglong)uVar3;
  if (*(int *)(local_78 + 0x90) < (int)uVar3) {
    FUN_1400117e0(param_1);
    return 1;
  }
  if (0 < (int)uVar3) {
    if (uVar3 < 4) {
      uVar18 = 0;
    }
    else {
      puVar11 = puVar22 + 0x1f;
      uVar18 = 0;
      do {
        *(byte *)(puVar11 + -0x18) = (byte)puVar11[-0x18] & 0xfb;
        *(byte *)(puVar11 + -0x10) = (byte)puVar11[-0x10] & 0xfb;
        *(byte *)(puVar11 + -8) = (byte)puVar11[-8] & 0xfb;
        *(byte *)puVar11 = (byte)*puVar11 & 0xfb;
        uVar18 = uVar18 + 4;
        puVar11 = puVar11 + 0x20;
      } while ((uVar3 & 0x7ffffffc) != uVar18);
      if ((uVar3 & 3) == 0) goto LAB_14008698e;
    }
    uVar16 = 0;
    do {
      pbVar20 = (byte *)((longlong)puVar22 + uVar16 + uVar18 * 0x20 + 0x1c);
      *pbVar20 = *pbVar20 & 0xfb;
      uVar16 = uVar16 + 0x20;
    } while ((uVar3 & 3) << 5 != uVar16);
  }
LAB_14008698e:
  *(undefined8 *)(param_2 + 0x58) = 0;
  lVar10 = *(longlong *)(param_2 + 0x50);
  while (lVar24 = lVar10, lVar24 != 0) {
    *(longlong *)(lVar24 + 0x58) = param_2;
    param_2 = lVar24;
    lVar10 = *(longlong *)(lVar24 + 0x50);
  }
  local_b0 = puVar22 + 2;
  local_90 = param_1;
  local_88 = puVar22;
LAB_1400869d0:
  if ((int)uVar19 < 1) {
    return 0;
  }
  local_a0 = *(int **)(param_2 + 0x20);
  local_a8 = local_a0 + 2;
  iVar21 = 0;
  local_64 = 0;
  puVar11 = local_b0;
  local_98 = param_2;
LAB_140086a34:
  local_60 = -1;
  if ((puVar11[5] & 4) == 0) {
    for (pbVar20 = *(byte **)puVar11; pbVar20 != (byte *)0x0;
        pbVar20 = *(byte **)(*(longlong *)(pbVar20 + 0x20) + 8)) {
      while( true ) {
        if ((*(uint *)(pbVar20 + 4) & 0x41000) == 0) {
          uVar6 = FUN_140089ee0((char *)pbVar20,&local_60);
          lVar10 = local_78;
          if ((int)uVar6 != 0) {
            if ((local_60 < 1) || (iVar12 = local_60, *local_a0 < local_60)) {
              FUN_1400117e0(param_1);
              return 1;
            }
            goto LAB_140086b94;
          }
          if ((*pbVar20 != 0x3b) || ((longlong)*local_a0 < 1)) goto LAB_140086b4f;
          lVar24 = *(longlong *)(pbVar20 + 8);
          lVar14 = 0;
          goto LAB_140086ae9;
        }
        if ((*(uint *)(pbVar20 + 4) & 0x40000) != 0) break;
        pbVar20 = *(byte **)(pbVar20 + 0x10);
        if (pbVar20 == (byte *)0x0) goto LAB_140086a20;
      }
    }
  }
  goto LAB_140086a20;
LAB_140086ae9:
  do {
    if ((*(byte *)(local_a8 + lVar14 * 8 + 5) & 3) == 0) {
      if (*(longlong *)(local_a8 + lVar14 * 8 + 2) == 0) {
        if (lVar24 == 0) {
LAB_140086b4a:
          iVar12 = (int)lVar14 + 1;
          goto LAB_140086b8c;
        }
      }
      else if (lVar24 != 0) {
        lVar17 = 0;
        do {
          bVar1 = *(byte *)(*(longlong *)(local_a8 + lVar14 * 8 + 2) + lVar17);
          if (bVar1 == *(byte *)(lVar24 + lVar17)) {
            if ((ulonglong)bVar1 == 0) goto LAB_140086b4a;
          }
          else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[*(byte *)(lVar24 + lVar17)]) break;
          lVar17 = lVar17 + 1;
        } while( true );
      }
    }
    lVar14 = lVar14 + 1;
  } while (lVar14 != *local_a0);
LAB_140086b4f:
  iVar13 = 0;
  iVar12 = 0;
  pbVar7 = (byte *)FUN_14007fd20(local_78,(char *)pbVar20,0,(undefined8 *)0x0);
  if (*(char *)(lVar10 + 99) == '\0') {
    piVar15 = *(int **)(local_98 + 0x20);
    uStack_b8 = 0;
    local_d0 = 0;
    uStack_c8 = 0;
    local_e0 = *(undefined8 *)(local_98 + 0x28);
    local_c0 = 0x80081;
    lVar10 = *param_1;
    uVar2 = *(undefined1 *)(lVar10 + 0x67);
    *(undefined1 *)(lVar10 + 0x67) = 1;
    local_e8 = param_1;
    local_d8 = piVar15;
    local_70 = pbVar7;
    bVar4 = FUN_140082ca0(&local_e8,(longlong)pbVar7);
    *(undefined1 *)(lVar10 + 0x67) = uVar2;
    param_1 = local_90;
    puVar22 = local_88;
    pbVar7 = local_70;
    iVar12 = iVar13;
    if (((int)CONCAT71(extraout_var,bVar4) == 0) && (0 < *piVar15)) {
      piVar23 = piVar15 + 2;
      lVar10 = 0;
      do {
        cVar5 = FUN_14007c680((longlong *)0x0,*(byte **)piVar23,local_70,0xffffffff);
        lVar10 = lVar10 + 1;
        if ((uint)CONCAT71(extraout_var_00,cVar5) < 2) {
          if (*(byte *)((longlong)local_90 + 0x10c) < 2) goto LAB_140086dbe;
          local_d8 = *(int **)(local_98 + 0x20);
          uStack_b8 = 0;
          local_d0 = 0;
          uStack_c8 = 0;
          local_e8 = local_90;
          local_e0 = *(undefined8 *)(local_98 + 0x28);
          lVar24 = *local_90;
          local_59 = *(undefined1 *)(lVar24 + 0x67);
          *(undefined1 *)(lVar24 + 0x67) = 1;
          local_c0 = 0x80081;
          local_118 = local_90;
          local_110 = FUN_140082ec0;
          local_108 = 0;
          uStack_100 = 0;
          local_f0 = &local_e8;
          iVar12 = *(int *)((longlong)local_90 + 0x114) + *(int *)(pbVar20 + 0x28);
          *(int *)((longlong)local_90 + 0x114) = iVar12;
          local_80 = local_d8;
          if (*(int *)(lVar24 + 0x94) < iVar12) {
            FUN_1400117e0(local_90);
          }
          else {
            FUN_14007c080((longlong)&local_118,(longlong)pbVar20);
            *(int *)((longlong)local_118 + 0x114) =
                 *(int *)((longlong)local_118 + 0x114) - *(int *)(pbVar20 + 0x28);
            *(uint *)(pbVar20 + 4) = *(uint *)(pbVar20 + 4) | (uint)local_c0 & 0x8010;
            if (uStack_c8._4_4_ < 1) {
              lVar14 = local_118[6];
              *(undefined1 *)(lVar24 + 0x67) = local_59;
              if ((0 < (int)lVar14) || (*local_80 < 1)) goto LAB_140086dbe;
              piVar15 = local_80 + 2;
              lVar24 = 0;
              goto LAB_140086de8;
            }
          }
          *(undefined1 *)(lVar24 + 0x67) = local_59;
          goto LAB_140086dbe;
        }
        piVar23 = piVar23 + 8;
        param_1 = local_90;
        puVar22 = local_88;
        pbVar7 = local_70;
      } while (lVar10 < *piVar15);
    }
  }
  goto joined_r0x000140086c93;
  while( true ) {
    lVar24 = lVar24 + 1;
    piVar15 = piVar15 + 8;
    if (*local_80 <= lVar24) break;
LAB_140086de8:
    cVar5 = FUN_14007c680((longlong *)0x0,*(byte **)piVar15,pbVar20,0xffffffff);
    if ((uint)CONCAT71(extraout_var_01,cVar5) < 2) break;
  }
LAB_140086dbe:
  param_1 = local_90;
  puVar22 = local_88;
  pbVar7 = local_70;
  iVar12 = (int)lVar10;
joined_r0x000140086c93:
  if (pbVar7 != (byte *)0x0) {
    FUN_14004fd70(local_78,(char *)pbVar7);
  }
LAB_140086b8c:
  if (iVar12 < 1) {
    local_64 = 1;
  }
  else {
LAB_140086b94:
    if (*(byte *)((longlong)param_1 + 0x10c) < 2) {
      puVar8 = FUN_14001cfd0(local_78,0x49);
      if (puVar8 == (undefined8 *)0x0) {
        return 1;
      }
      *puVar8 = 0;
      puVar8[1] = 0;
      puVar8[6] = 0;
      puVar8[7] = 0;
      puVar8[4] = 0;
      puVar8[5] = 0;
      puVar8[2] = 0;
      puVar8[3] = 0;
      puVar8[8] = 0;
      *(undefined1 *)puVar8 = 0x9a;
      *(undefined2 *)((longlong)puVar8 + 0x32) = 0xffff;
      puVar8[1] = puVar8 + 9;
      *(undefined1 *)(puVar8 + 9) = 0;
      *(undefined4 *)(puVar8 + 5) = 1;
      *(undefined4 *)((longlong)puVar8 + 4) = 0x400;
      *(int *)(puVar8 + 1) = iVar12;
      pbVar7 = *(byte **)puVar11;
      if (*(byte **)puVar11 == pbVar20) {
        *(undefined8 **)puVar11 = puVar8;
      }
      else {
        do {
          pbVar9 = pbVar7;
          pbVar7 = *(byte **)(pbVar9 + 0x10);
        } while (*pbVar7 == 0x70);
        *(undefined8 **)(pbVar9 + 0x10) = puVar8;
      }
      FUN_14004fd70(local_78,(char *)pbVar20);
      *(short *)(puVar11 + 6) = (short)iVar12;
    }
    *(byte *)(puVar11 + 5) = (byte)puVar11[5] | 4;
  }
LAB_140086a20:
  iVar21 = iVar21 + 1;
  puVar11 = puVar11 + 8;
  uVar3 = *puVar22;
  uVar19 = (ulonglong)uVar3;
  if ((int)uVar3 <= iVar21) goto LAB_140086e20;
  goto LAB_140086a34;
LAB_140086e20:
  param_2 = *(longlong *)(local_98 + 0x58);
  if ((param_2 == 0) || (local_64 == 0)) {
    if ((int)uVar3 < 1) {
      return 0;
    }
    lVar10 = 0;
    do {
      if ((*(byte *)((longlong)puVar22 + lVar10 + 0x1c) & 4) == 0) {
        FUN_1400117e0(param_1);
        return 1;
      }
      lVar10 = lVar10 + 0x20;
    } while (uVar19 * 0x20 != lVar10);
    return 0;
  }
  goto LAB_1400869d0;
}

