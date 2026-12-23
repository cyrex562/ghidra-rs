
uint FUN_1400a9460(ulonglong *param_1,longlong *param_2,int *param_3,uint param_4,uint param_5,
                  uint param_6)

{
  int *piVar1;
  char cVar2;
  ushort uVar3;
  uint uVar4;
  int iVar5;
  int *piVar6;
  int *piVar7;
  char *pcVar8;
  undefined8 uVar9;
  uint *puVar10;
  int iVar11;
  uint uVar12;
  uint uVar13;
  ulonglong uVar14;
  char *pcVar15;
  int *piVar16;
  int *piVar17;
  longlong lVar18;
  undefined8 *puVar19;
  int iVar20;
  longlong lVar21;
  undefined1 uVar22;
  ulonglong uVar23;
  longlong lVar24;
  ulonglong uVar25;
  longlong lVar26;
  uint uVar27;
  uint *puVar28;
  ulonglong uVar29;
  uint uVar30;
  char *pcVar31;
  undefined8 *local_78;
  uint local_70;
  uint local_6c;
  longlong local_68;
  uint local_5c;
  
  pcVar31 = (char *)*param_2;
  cVar2 = *pcVar31;
  if (cVar2 == '5') {
LAB_1400a94a9:
    uVar14 = FUN_140074a40(param_1,*(byte **)(pcVar31 + 0x18),(ulonglong)param_6);
    param_6 = (uint)uVar14;
    goto LAB_1400a94ba;
  }
  uVar14 = param_1[2];
  if (cVar2 == '2') {
    iVar11 = *(int *)(uVar14 + 0x98);
    lVar18 = (longlong)iVar11;
    if (iVar11 < *(int *)(uVar14 + 0x9c)) {
      *(int *)(uVar14 + 0x98) = iVar11 + 1;
      lVar26 = *(longlong *)(uVar14 + 0x90);
      *(undefined8 *)(lVar26 + lVar18 * 0x18) = 0x49;
      *(uint *)(lVar26 + 8 + lVar18 * 0x18) = param_6;
      *(undefined4 *)(lVar26 + 0xc + lVar18 * 0x18) = 0;
      *(undefined8 *)(lVar26 + 0x10 + lVar18 * 0x18) = 0;
    }
    else {
      FUN_1400535b0(uVar14,0x49,0,param_6,0);
    }
    goto LAB_1400a94ba;
  }
  if (cVar2 == '-') goto LAB_1400a94a9;
  lVar18 = *(longlong *)(param_3 + 0x14);
  if (((*(byte *)(lVar18 + 0x29) & 4) == 0) && (*(longlong *)(lVar18 + 0x20) != 0)) {
    param_5 = param_5 ^ *(char *)(*(longlong *)(*(longlong *)(lVar18 + 0x20) + 0x38) +
                                 (longlong)(int)param_4) != '\0';
  }
  if (0 < (int)param_4) {
    uVar23 = 0;
    do {
      puVar19 = *(undefined8 **)(*(longlong *)(lVar18 + 0x38) + uVar23 * 8);
      if ((puVar19 != (undefined8 *)0x0) && ((char *)*puVar19 == pcVar31)) goto LAB_1400a9577;
      uVar23 = uVar23 + 1;
    } while (param_4 != uVar23);
  }
  uVar3 = *(ushort *)(lVar18 + 0x2c);
  uVar27 = 0;
  if ((int)param_4 < (int)(uint)uVar3) {
    lVar26 = *(longlong *)(lVar18 + 0x38);
    lVar24 = (longlong)(int)param_4;
    uVar29 = (ulonglong)uVar3 - lVar24;
    uVar23 = (ulonglong)((uint)uVar29 & 3);
    uVar27 = 0;
    if (lVar24 - (ulonglong)uVar3 < 0xfffffffffffffffd) {
      uVar29 = uVar29 & 0xfffffffffffffffc;
      uVar27 = 0;
      do {
        uVar27 = (uint)((char *)**(undefined8 **)(lVar26 + 0x18 + lVar24 * 8) == pcVar31) +
                 (uint)((char *)**(undefined8 **)(lVar26 + 0x10 + lVar24 * 8) == pcVar31) +
                 (uint)((char *)**(undefined8 **)(lVar26 + 8 + lVar24 * 8) == pcVar31) +
                 ((char *)**(undefined8 **)(lVar26 + lVar24 * 8) == pcVar31) + uVar27;
        lVar24 = lVar24 + 4;
        uVar29 = uVar29 - 4;
      } while (uVar29 != 0);
      if (uVar23 == 0) goto LAB_1400a965a;
    }
    uVar29 = 0;
    do {
      uVar27 = uVar27 + ((char *)**(undefined8 **)(lVar26 + lVar24 * 8 + uVar29 * 8) == pcVar31);
      uVar29 = uVar29 + 1;
    } while (uVar23 != uVar29);
  }
LAB_1400a965a:
  local_70 = 0;
  local_6c = param_5;
  local_68 = lVar18;
  local_5c = param_4;
  if (((pcVar31[5] & 8U) == 0) || (**(int **)(*(longlong *)(pcVar31 + 0x20) + 0x20) == 1)) {
    local_78 = (undefined8 *)0x0;
    iVar11 = FUN_14007d450(param_1,(longlong)pcVar31,(uint *)0x4,(ulonglong *)0x0,0,&local_70);
  }
  else {
    uVar23 = *param_1;
    pcVar15 = FUN_14007fd20(uVar23,pcVar31,0,(undefined8 *)0x0);
    if (*(char *)(uVar23 + 99) == '\0') {
      piVar6 = *(int **)(*(longlong *)(pcVar15 + 0x20) + 0x20);
      piVar7 = *(int **)(*(longlong *)(pcVar15 + 0x10) + 0x20);
      uVar29 = (ulonglong)*(ushort *)(local_68 + 0x2c);
      if ((int)local_5c < (int)(uint)*(ushort *)(local_68 + 0x2c)) {
        lVar26 = (longlong)(int)local_5c;
        piVar16 = (int *)0x0;
        piVar17 = (int *)0x0;
        lVar18 = local_68;
        do {
          puVar19 = *(undefined8 **)(*(longlong *)(lVar18 + 0x38) + lVar26 * 8);
          if ((char *)*puVar19 == pcVar31) {
            lVar24 = (longlong)*(int *)((longlong)puVar19 + 0x24) + -1;
            pcVar8 = *(char **)(piVar6 + lVar24 * 8 + 2);
            if (pcVar8 != (char *)0x0) {
              if (piVar16 == (int *)0x0) {
                piVar16 = (int *)FUN_1400b0080(*param_1,pcVar8);
              }
              else {
                iVar11 = *piVar16;
                lVar18 = (longlong)iVar11;
                if (iVar11 < piVar16[1]) {
                  *piVar16 = iVar11 + 1;
                  piVar1 = piVar16 + lVar18 * 8 + 4;
                  piVar1[0] = 0;
                  piVar1[1] = 0;
                  piVar1[2] = 0;
                  piVar1[3] = 0;
                  (piVar16 + lVar18 * 8 + 8)[0] = 0;
                  (piVar16 + lVar18 * 8 + 8)[1] = 0;
                  *(char **)(piVar16 + lVar18 * 8 + 2) = pcVar8;
                }
                else {
                  piVar16 = FUN_1400b0150(*param_1,piVar16,pcVar8);
                }
              }
              (piVar6 + lVar24 * 8 + 2)[0] = 0;
              (piVar6 + lVar24 * 8 + 2)[1] = 0;
              pcVar8 = *(char **)(piVar7 + lVar24 * 8 + 2);
              if (piVar17 == (int *)0x0) {
                piVar17 = (int *)FUN_1400b0080(*param_1,pcVar8);
              }
              else {
                iVar11 = *piVar17;
                lVar18 = (longlong)iVar11;
                if (iVar11 < piVar17[1]) {
                  *piVar17 = iVar11 + 1;
                  piVar1 = piVar17 + lVar18 * 8 + 4;
                  piVar1[0] = 0;
                  piVar1[1] = 0;
                  piVar1[2] = 0;
                  piVar1[3] = 0;
                  (piVar17 + lVar18 * 8 + 8)[0] = 0;
                  (piVar17 + lVar18 * 8 + 8)[1] = 0;
                  *(char **)(piVar17 + lVar18 * 8 + 2) = pcVar8;
                }
                else {
                  piVar17 = FUN_1400b0150(*param_1,piVar17,pcVar8);
                }
              }
              (piVar7 + lVar24 * 8 + 2)[0] = 0;
              (piVar7 + lVar24 * 8 + 2)[1] = 0;
              uVar29 = (ulonglong)*(ushort *)(local_68 + 0x2c);
              lVar18 = local_68;
            }
          }
          lVar26 = lVar26 + 1;
        } while (lVar26 < (longlong)uVar29);
      }
      else {
        piVar17 = (int *)0x0;
        piVar16 = (int *)0x0;
      }
      if (piVar6 != (int *)0x0) {
        FUN_140055d40(uVar23,piVar6);
      }
      if (piVar7 != (int *)0x0) {
        FUN_140055d40(uVar23,piVar7);
      }
      *(int **)(*(longlong *)(pcVar15 + 0x10) + 0x20) = piVar17;
      *(int **)(*(longlong *)(pcVar15 + 0x20) + 0x20) = piVar16;
      if ((piVar17 != (int *)0x0) && (*piVar17 == 1)) {
        uVar9 = *(undefined8 *)(piVar17 + 2);
        piVar17[2] = 0;
        piVar17[3] = 0;
        if (*(char **)(pcVar15 + 0x10) != (char *)0x0) {
          FUN_14004fd70(uVar23,*(char **)(pcVar15 + 0x10));
        }
        *(undefined8 *)(pcVar15 + 0x10) = uVar9;
      }
      puVar28 = *(uint **)(*(longlong *)(pcVar15 + 0x20) + 0x48);
      if ((puVar28 != (uint *)0x0) && (uVar4 = *puVar28, 0 < (int)uVar4)) {
        if (uVar4 < 8) {
          uVar29 = 0;
        }
        else {
          uVar29 = 0;
          puVar10 = puVar28;
          do {
            *(undefined2 *)(puVar10 + 8) = 0;
            *(undefined2 *)(puVar10 + 0x10) = 0;
            *(undefined2 *)(puVar10 + 0x18) = 0;
            *(undefined2 *)(puVar10 + 0x20) = 0;
            *(undefined2 *)(puVar10 + 0x28) = 0;
            *(undefined2 *)(puVar10 + 0x30) = 0;
            *(undefined2 *)(puVar10 + 0x38) = 0;
            *(undefined2 *)(puVar10 + 0x40) = 0;
            uVar29 = uVar29 + 8;
            puVar10 = puVar10 + 0x40;
          } while ((uVar4 & 0x7ffffff8) != uVar29);
          if ((uVar4 & 7) == 0) goto LAB_1400a9998;
        }
        uVar25 = 0;
        do {
          *(undefined2 *)((longlong)puVar28 + uVar25 + uVar29 * 0x20 + 0x20) = 0;
          uVar25 = uVar25 + 0x20;
        } while ((uVar4 & 7) << 5 != uVar25);
      }
LAB_1400a9998:
      if (*(char *)(uVar23 + 99) == '\0') {
        local_78 = (undefined8 *)FUN_14000e500(*param_1,(ulonglong)uVar27 << 2);
        iVar20 = FUN_14007d450(param_1,(longlong)pcVar15,(uint *)0x4,(ulonglong *)0x0,
                               (longlong)local_78,&local_70);
        *(uint *)(*param_2 + 0x2c) = local_70;
      }
      else {
        iVar20 = 5;
        local_78 = (undefined8 *)0x0;
      }
LAB_1400a99f9:
      FUN_14004fd70(uVar23,pcVar15);
      iVar11 = iVar20;
    }
    else {
      iVar11 = 5;
      iVar20 = 5;
      local_78 = (undefined8 *)0x0;
      if (pcVar15 != (char *)0x0) goto LAB_1400a99f9;
    }
    pcVar31 = (char *)*param_2;
  }
  uVar4 = local_70;
  cVar2 = (local_6c == (iVar11 == 4)) * '\x04' + '\"';
  iVar20 = *(int *)(uVar14 + 0x98);
  lVar18 = (longlong)iVar20;
  if (iVar20 < *(int *)(uVar14 + 0x9c)) {
    *(int *)(uVar14 + 0x98) = iVar20 + 1;
    lVar26 = *(longlong *)(uVar14 + 0x90);
    *(char *)(lVar26 + lVar18 * 0x18) = cVar2;
    *(undefined2 *)(lVar26 + 2 + lVar18 * 0x18) = 0;
    *(uint *)(lVar26 + 4 + lVar18 * 0x18) = local_70;
    *(undefined1 *)(lVar26 + 1 + lVar18 * 0x18) = 0;
    puVar19 = (undefined8 *)(lVar26 + 8 + lVar18 * 0x18);
    *puVar19 = 0;
    puVar19[1] = 0;
  }
  else {
    FUN_1400535b0(uVar14,cVar2,local_70,0,0);
  }
  uVar12 = *(uint *)(local_68 + 0x28);
  *(uint *)(local_68 + 0x28) = uVar12 | 0x800;
  if (param_3[0x10] == 0) {
    iVar20 = *(int *)((longlong)param_1 + 0x44) + -1;
    *(int *)((longlong)param_1 + 0x44) = iVar20;
    param_3[4] = iVar20;
  }
  if ((0 < (int)local_5c) && ((uVar12 & 0x100000) == 0)) {
    *(uint *)(local_68 + 0x28) = uVar12 | 0x40800;
  }
  iVar20 = param_3[0x10];
  lVar18 = (longlong)(int)uVar27 + (longlong)iVar20;
  param_3[0x10] = (int)lVar18;
  puVar19 = FUN_140032fe0(*param_1,*(undefined8 **)(param_3 + 0x12),lVar18 * 0x14);
  *(undefined8 **)(param_3 + 0x12) = puVar19;
  if (puVar19 == (undefined8 *)0x0) {
    param_3[0x10] = 0;
  }
  else {
    uVar23 = (ulonglong)*(ushort *)(local_68 + 0x2c);
    lVar18 = local_68;
    if ((int)local_5c < (int)(uint)*(ushort *)(local_68 + 0x2c)) {
      puVar28 = (uint *)((longlong)puVar19 + (longlong)iVar20 * 0x14);
      local_6c = CONCAT31(local_6c._1_3_,local_6c == (iVar11 == 4)) | 4;
      lVar26 = (longlong)(int)local_5c;
      uVar12 = param_6 - local_5c;
      iVar20 = 0;
      lVar24 = 0;
      uVar27 = param_6;
      do {
        if ((char *)**(undefined8 **)(*(longlong *)(lVar18 + 0x38) + lVar26 * 8) == pcVar31) {
          if (iVar11 == 1) {
            uVar13 = *(uint *)(uVar14 + 0x98);
            if ((int)uVar13 < *(int *)(uVar14 + 0x9c)) {
              lVar21 = (longlong)(int)uVar13;
              *(uint *)(uVar14 + 0x98) = uVar13 + 1;
              lVar18 = *(longlong *)(uVar14 + 0x90);
              *(undefined4 *)(lVar18 + lVar21 * 0x18) = 0x85;
              *(uint *)(lVar18 + 4 + lVar21 * 0x18) = uVar4;
              *(uint *)(lVar18 + 8 + lVar21 * 0x18) = uVar27;
              *(undefined4 *)(lVar18 + 0xc + lVar21 * 0x18) = 0;
              goto LAB_1400a9c34;
            }
            uVar22 = 0x85;
            uVar30 = uVar27;
            uVar13 = 0;
LAB_1400a9c4b:
            uVar13 = FUN_1400535b0(uVar14,uVar22,uVar4,uVar30,uVar13);
          }
          else {
            if (local_78 == (undefined8 *)0x0) {
              uVar30 = 0;
            }
            else {
              lVar18 = (longlong)iVar20;
              iVar20 = iVar20 + 1;
              uVar30 = *(uint *)((longlong)local_78 + lVar18 * 4);
            }
            uVar13 = *(uint *)(uVar14 + 0x98);
            if (*(int *)(uVar14 + 0x9c) <= (int)uVar13) {
              uVar22 = 0x5c;
              uVar13 = uVar27;
              goto LAB_1400a9c4b;
            }
            lVar21 = (longlong)(int)uVar13;
            *(uint *)(uVar14 + 0x98) = uVar13 + 1;
            lVar18 = *(longlong *)(uVar14 + 0x90);
            *(undefined4 *)(lVar18 + lVar21 * 0x18) = 0x5c;
            *(uint *)(lVar18 + 4 + lVar21 * 0x18) = uVar4;
            *(uint *)(lVar18 + 8 + lVar21 * 0x18) = uVar30;
            *(uint *)(lVar18 + 0xc + lVar21 * 0x18) = uVar27;
LAB_1400a9c34:
            *(undefined8 *)(lVar18 + 0x10 + lVar21 * 0x18) = 0;
          }
          puVar28[1] = uVar13;
          iVar5 = *(int *)(uVar14 + 0x98);
          lVar18 = (longlong)iVar5;
          if (iVar5 < *(int *)(uVar14 + 0x9c)) {
            *(int *)(uVar14 + 0x98) = iVar5 + 1;
            lVar21 = *(longlong *)(uVar14 + 0x90);
            *(undefined4 *)(lVar21 + lVar18 * 0x18) = 0x32;
            *(uint *)(lVar21 + 4 + lVar18 * 0x18) = uVar27;
            puVar19 = (undefined8 *)(lVar21 + 8 + lVar18 * 0x18);
            *puVar19 = 0;
            puVar19[1] = 0;
          }
          else {
            FUN_1400535b0(uVar14,0x32,uVar27,0,0);
          }
          if (lVar24 == 0) {
            *puVar28 = uVar4;
            *(undefined1 *)(puVar28 + 4) = (undefined1)local_6c;
            if ((int)local_5c < 1) {
              puVar28[3] = 0;
            }
            else {
              puVar28[2] = uVar12;
              puVar28[3] = local_5c;
            }
          }
          else {
            *(undefined1 *)(puVar28 + 4) = 0xb3;
          }
          puVar28 = puVar28 + 5;
          uVar23 = (ulonglong)*(ushort *)(local_68 + 0x2c);
          lVar18 = local_68;
        }
        lVar26 = lVar26 + 1;
        lVar24 = lVar24 + -1;
        uVar27 = uVar27 + 1;
      } while (lVar26 < (longlong)uVar23);
    }
    if ((0 < (int)local_5c) && ((*(ushort *)(lVar18 + 0x29) & 0x1004) == 0)) {
      iVar11 = param_3[2];
      iVar20 = *(int *)(uVar14 + 0x98);
      lVar18 = (longlong)iVar20;
      if (iVar20 < *(int *)(uVar14 + 0x9c)) {
        *(int *)(uVar14 + 0x98) = iVar20 + 1;
        lVar26 = *(longlong *)(uVar14 + 0x90);
        *(undefined4 *)(lVar26 + lVar18 * 0x18) = 0x7b;
        *(int *)(lVar26 + 4 + lVar18 * 0x18) = iVar11;
        *(undefined4 *)(lVar26 + 8 + lVar18 * 0x18) = 0;
        *(uint *)(lVar26 + 0xc + lVar18 * 0x18) = local_5c;
        *(undefined8 *)(lVar26 + 0x10 + lVar18 * 0x18) = 0;
      }
      else {
        FUN_1400535b0(uVar14,0x7b,iVar11,0,local_5c);
      }
    }
  }
  if (local_78 == (undefined8 *)0x0) goto LAB_1400a94ba;
  uVar14 = *param_1;
  if (uVar14 != 0) {
    if (*(longlong *)(uVar14 + 0x300) != 0) {
      FUN_14001cf80(uVar14,(ulonglong)local_78);
      goto LAB_1400a94ba;
    }
    if (local_78 < *(undefined8 **)(uVar14 + 0x1f0)) {
      if (*(undefined8 **)(uVar14 + 0x1e0) <= local_78) {
        *local_78 = *(undefined8 *)(uVar14 + 0x1d8);
        *(undefined8 **)(uVar14 + 0x1d8) = local_78;
        goto LAB_1400a94ba;
      }
      if (*(undefined8 **)(uVar14 + 0x1e8) <= local_78) {
        *local_78 = *(undefined8 *)(uVar14 + 0x1c8);
        *(undefined8 **)(uVar14 + 0x1c8) = local_78;
        goto LAB_1400a94ba;
      }
    }
  }
  if (DAT_14011ca28 != 0) {
    iVar11 = (*DAT_14011ca60)(local_78);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar11;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(local_78);
LAB_1400a94ba:
  if (((*(byte *)(*(longlong *)(param_3 + 0x14) + 0x2a) & 0x20) == 0) ||
     ((*(byte *)((longlong)param_2 + 0x15) & 8) == 0)) {
LAB_1400a9577:
    FUN_1400aa080(param_3,param_2);
  }
  return param_6;
}

