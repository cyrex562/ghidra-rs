
int FUN_1400a4900(longlong *param_1,ulonglong param_2,ulonglong param_3)

{
  undefined1 (*pauVar1) [16];
  longlong lVar2;
  int iVar3;
  longlong lVar4;
  ulonglong *puVar5;
  uint *puVar6;
  longlong *plVar7;
  bool bVar8;
  undefined1 (*pauVar9) [16];
  undefined1 *puVar10;
  undefined8 uVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  char cVar14;
  ushort uVar15;
  char *pcVar16;
  ushort uVar17;
  byte *pbVar18;
  uint *puVar19;
  ulonglong uVar20;
  longlong lVar21;
  ulonglong uVar22;
  int iVar23;
  uint uVar24;
  longlong lVar25;
  ulonglong uVar26;
  int iVar27;
  ulonglong uVar28;
  int *piVar29;
  longlong *plVar30;
  ulonglong uVar31;
  int iVar32;
  uint uVar33;
  bool bVar34;
  ulonglong local_70;
  int local_48;
  uint local_44;
  
  lVar4 = param_1[1];
  puVar5 = (ulonglong *)param_1[3];
  lVar2 = ((undefined8 *)*param_1)[1] + (ulonglong)(byte)puVar5[2] * 0x70;
  puVar6 = (uint *)param_1[2];
  iVar32 = *(int *)(lVar4 + 0x14);
  if (iVar32 < 1) {
    lVar21 = 0;
  }
  else {
    pbVar18 = (byte *)(*(longlong *)(lVar4 + 0x20) + 0x12);
    iVar27 = 0;
    do {
      if (((*(int *)(pbVar18 + 10) == *(int *)(lVar2 + 0x4c)) &&
          ((*(ulonglong *)(pbVar18 + 0x16) & param_3) == 0)) &&
         ((*(ushort *)(pbVar18 + 2) & 0xf7ff) != 0)) {
        iVar27 = iVar27 + (uint)((*pbVar18 & 0x80) == 0);
      }
      pbVar18 = pbVar18 + 0x38;
      iVar32 = iVar32 + -1;
    } while (iVar32 != 0);
    lVar21 = (longlong)iVar27;
  }
  plVar7 = *(longlong **)*param_1;
  uVar33 = 0;
  if (puVar6 != (uint *)0x0) {
    uVar24 = *puVar6;
    uVar28 = 0;
    if (0 < (int)uVar24) {
      puVar19 = puVar6 + 6;
      uVar28 = 0;
      do {
        if (((**(char **)(puVar19 + -4) != -0x5a) ||
            (*(int *)(*(char **)(puVar19 + -4) + 0x2c) != *(int *)(lVar2 + 0x4c))) ||
           ((*puVar19 & 2) != 0)) goto LAB_1400a49f9;
        uVar28 = uVar28 + 1;
        puVar19 = puVar19 + 8;
      } while (uVar24 != uVar28);
      uVar28 = (ulonglong)uVar24;
    }
LAB_1400a49f9:
    uVar33 = 0;
    if ((uint)uVar28 == uVar24) {
      uVar33 = uVar24;
    }
  }
  uVar28 = (longlong)(int)uVar33 * 8 + lVar21 * 0x14 + 0x70;
  if (*plVar7 == 0) {
    pauVar9 = (undefined1 (*) [16])FUN_140002c10(uVar28);
  }
  else {
    pauVar9 = (undefined1 (*) [16])FUN_14001cfd0(*plVar7,uVar28);
  }
  if (pauVar9 == (undefined1 (*) [16])0x0) {
    FUN_1400117e0(plVar7);
    return 7;
  }
  iVar27 = 0;
  FUN_1400d1de0(pauVar9,0,uVar28);
  pauVar1 = pauVar9 + 7;
  puVar10 = pauVar9[7] + lVar21 * 0xc;
  *(uint *)pauVar9[1] = uVar33;
  *(undefined1 (**) [16])(*pauVar9 + 8) = pauVar1;
  *(undefined1 **)(pauVar9[1] + 8) = puVar10;
  *(undefined1 **)pauVar9[2] = puVar10 + (longlong)(int)uVar33 * 8;
  *(longlong *)pauVar9[6] = lVar4;
  *(longlong **)(pauVar9[6] + 8) = plVar7;
  iVar32 = *(int *)(lVar4 + 0x14);
  if (iVar32 < 1) {
    local_44 = 0;
  }
  else {
    plVar30 = *(longlong **)(lVar4 + 0x20);
    iVar3 = *(int *)(lVar2 + 0x4c);
    iVar23 = 0;
    iVar27 = 0;
    local_44 = 0;
    do {
      if (((*(int *)((longlong)plVar30 + 0x1c) == iVar3) && ((plVar30[5] & param_3) == 0)) &&
         (((uVar17 = *(ushort *)((longlong)plVar30 + 0x14), (uVar17 & 0xf7ff) != 0 &&
           ((*(byte *)((longlong)plVar30 + 0x12) & 0x80) == 0)) &&
          (((*(byte *)(lVar2 + 0x44) & 8) == 0 || ((*(byte *)(*plVar30 + 4) & 1) != 0)))))) {
        lVar25 = (longlong)iVar27;
        *(int *)(*pauVar1 + lVar25 * 0xc) = (int)plVar30[4];
        *(int *)(pauVar9[7] + lVar25 * 0xc + 8) = iVar23;
        uVar17 = uVar17 & 0x1fff;
        uVar15 = uVar17;
        if (uVar17 == 1) {
          uVar15 = 2;
        }
        if (uVar15 == 0x40) {
          cVar14 = *(char *)((longlong)plVar30 + 0x17);
LAB_1400a4da1:
          (*pauVar1)[lVar25 * 0xc + 4] = cVar14;
        }
        else {
          if ((uVar15 & 0x180) != 0) {
            cVar14 = 'H' - (uVar15 == 0x100);
            goto LAB_1400a4da1;
          }
          (*pauVar1)[lVar25 * 0xc + 4] = (char)uVar15;
          if ((uVar15 & 0x3c) != 0) {
            pcVar16 = *(char **)(*plVar30 + 0x18);
            cVar14 = *pcVar16;
            if (cVar14 == -0x51) {
              cVar14 = pcVar16[2];
            }
            if (cVar14 != -0x50) {
              if (cVar14 != -0x77) goto LAB_1400a4cff;
              pcVar16 = *(char **)(pcVar16 + 0x20);
            }
            if (1 < **(int **)(pcVar16 + 0x20)) {
              uVar24 = 1 << ((byte)iVar27 & 0x1f);
              if (0xf < iVar27) {
                uVar24 = 0;
              }
              local_44 = local_44 | uVar24;
              if (uVar17 == 0x10) {
                cVar14 = '\b';
              }
              else {
                if (uVar17 != 4) goto LAB_1400a4cff;
                cVar14 = ' ';
              }
              goto LAB_1400a4da1;
            }
          }
        }
LAB_1400a4cff:
        iVar27 = iVar27 + 1;
      }
      iVar23 = iVar23 + 1;
      plVar30 = plVar30 + 7;
    } while (iVar32 != iVar23);
  }
  *(int *)*pauVar9 = iVar27;
  if (0 < (int)uVar33) {
    if (uVar33 == 1) {
      uVar28 = 0;
    }
    else {
      puVar19 = puVar6 + 0xe;
      uVar28 = 0;
      do {
        *(int *)(pauVar9[7] + uVar28 * 8 + lVar21 * 0xc) =
             (int)*(short *)(*(longlong *)(puVar19 + -0xc) + 0x30);
        pauVar9[7][uVar28 * 8 + lVar21 * 0xc + 4] = (byte)puVar19[-8] & 1;
        *(int *)(pauVar9[7] + uVar28 * 8 + lVar21 * 0xc + 8) =
             (int)*(short *)(*(longlong *)(puVar19 + -4) + 0x30);
        pauVar9[7][uVar28 * 8 + lVar21 * 0xc + 0xc] = (byte)*puVar19 & 1;
        uVar28 = uVar28 + 2;
        puVar19 = puVar19 + 0x10;
      } while ((uVar33 & 0x7ffffffe) != uVar28);
      if ((uVar33 & 1) == 0) goto LAB_1400a4b91;
    }
    *(int *)(puVar10 + uVar28 * 8) = (int)*(short *)(*(longlong *)(puVar6 + uVar28 * 8 + 2) + 0x30);
    pauVar9[7][uVar28 * 8 + lVar21 * 0xc + 4] = (byte)puVar6[uVar28 * 8 + 6] & 1;
  }
LAB_1400a4b91:
  *(undefined2 *)((longlong)puVar5 + 0x12) = 0;
  *(undefined4 *)(puVar5 + 5) = 0x400;
  *(undefined2 *)((longlong)puVar5 + 0x2c) = 0;
  *(undefined1 *)((longlong)puVar5 + 0x1c) = 0;
  uVar33 = *(uint *)*pauVar9;
  uVar11 = FUN_1400a63d0(*plVar7,(longlong)puVar5,uVar33);
  if ((int)uVar11 != 0) {
    lVar2 = *plVar7;
    if (lVar2 != 0) {
      if (*(longlong *)(lVar2 + 0x300) != 0) {
        FUN_14001cf80(lVar2,(ulonglong)pauVar9);
        return 7;
      }
      if (pauVar9 < *(undefined1 (**) [16])(lVar2 + 0x1f0)) {
        if (*(undefined1 (**) [16])(lVar2 + 0x1e0) <= pauVar9) {
          *(undefined8 *)*pauVar9 = *(undefined8 *)(lVar2 + 0x1d8);
          *(undefined1 (**) [16])(lVar2 + 0x1d8) = pauVar9;
          return 7;
        }
        if (*(undefined1 (**) [16])(lVar2 + 0x1e8) <= pauVar9) {
          *(undefined8 *)*pauVar9 = *(undefined8 *)(lVar2 + 0x1c8);
          *(undefined1 (**) [16])(lVar2 + 0x1c8) = pauVar9;
          return 7;
        }
      }
    }
    if (DAT_14011ca28 != 0) {
      iVar32 = (*DAT_14011ca60)(pauVar9);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar32;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(pauVar9);
    return 7;
  }
  iVar27 = 0;
  uVar28 = FUN_1400a64f0(param_1,param_2,0xffffffffffffffff,0,(uint *)pauVar9,(ushort)local_44,
                         &local_48);
  iVar32 = (int)uVar28;
  if ((int)uVar28 == 0) {
    uVar22 = ~param_2;
    uVar28 = *puVar5;
    if (local_48 != 0 || (uVar28 & uVar22) != 0) {
      if (local_48 == 0) {
        local_70 = 0;
        bVar34 = false;
      }
      else {
        uVar12 = FUN_1400a64f0(param_1,param_2,0xffffffffffffffff,1,(uint *)pauVar9,(ushort)local_44
                               ,&local_48);
        iVar27 = (int)uVar12;
        local_70 = *puVar5 & uVar22;
        bVar34 = local_70 == 0;
        if (iVar27 != 0) goto LAB_1400a503e;
      }
      uVar12 = 0;
      bVar8 = bVar34;
      do {
        if ((int)uVar33 < 1) {
LAB_1400a4fa6:
          iVar27 = 0;
          if (!bVar34) {
            uVar28 = FUN_1400a64f0(param_1,param_2,param_2,0,(uint *)pauVar9,(ushort)local_44,
                                   &local_48);
            iVar27 = (int)uVar28;
            if (local_48 == 0) {
              bVar8 = true;
            }
          }
          if (!bVar8 && iVar27 == 0) {
            uVar28 = FUN_1400a64f0(param_1,param_2,param_2,1,(uint *)pauVar9,(ushort)local_44,
                                   &local_48);
            iVar32 = (int)uVar28;
            goto LAB_1400a4c18;
          }
          break;
        }
        lVar2 = *(longlong *)(lVar4 + 0x20);
        if (uVar33 == 1) {
          uVar20 = 0xffffffffffffffff;
          uVar26 = 0;
LAB_1400a4f04:
          uVar13 = *(ulonglong *)
                    (lVar2 + 0x28 +
                    (longlong)*(int *)(*(longlong *)(*pauVar9 + 8) + 8 + uVar26 * 0xc) * 0x38) &
                   uVar22;
          uVar26 = uVar20;
          if (uVar13 < uVar20) {
            uVar26 = uVar13;
          }
          if (uVar12 < uVar13) {
            uVar20 = uVar26;
          }
        }
        else {
          piVar29 = (int *)(*(longlong *)(*pauVar9 + 8) + 0x14);
          uVar20 = 0xffffffffffffffff;
          uVar26 = 0;
          do {
            uVar31 = *(ulonglong *)(lVar2 + 0x28 + (longlong)piVar29[-3] * 0x38) & uVar22;
            uVar13 = uVar20;
            if (uVar31 < uVar20) {
              uVar13 = uVar31;
            }
            if (uVar31 <= uVar12) {
              uVar13 = uVar20;
            }
            uVar31 = *(ulonglong *)(lVar2 + 0x28 + (longlong)*piVar29 * 0x38) & uVar22;
            uVar20 = uVar13;
            if (uVar31 < uVar13) {
              uVar20 = uVar31;
            }
            if (uVar31 <= uVar12) {
              uVar20 = uVar13;
            }
            uVar26 = uVar26 + 2;
            piVar29 = piVar29 + 6;
          } while ((uVar33 & 0x7ffffffe) != uVar26);
          if ((uVar33 & 1) != 0) goto LAB_1400a4f04;
        }
        if (uVar20 == 0xffffffffffffffff) goto LAB_1400a4fa6;
        iVar27 = 0;
        if ((uVar20 != (uVar28 & uVar22)) && (uVar20 != local_70)) {
          uVar12 = FUN_1400a64f0(param_1,param_2,uVar20 | param_2,0,(uint *)pauVar9,(ushort)local_44
                                 ,&local_48);
          iVar27 = (int)uVar12;
          if ((*puVar5 == param_2) && (bVar34 = true, local_48 == 0)) {
            bVar8 = true;
          }
        }
        uVar12 = uVar20;
      } while (iVar27 == 0);
    }
  }
  else {
LAB_1400a4c18:
    iVar27 = iVar32;
  }
LAB_1400a503e:
  if ((*(int *)(pauVar9[3] + 8) != 0) && (lVar2 = *(longlong *)pauVar9[3], lVar2 != 0)) {
    if (DAT_14011ca28 != 0) {
      iVar32 = (*DAT_14011ca60)(lVar2);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar32;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(lVar2);
  }
  lVar2 = *plVar7;
  if (lVar2 != 0) {
    if (*(longlong *)(lVar2 + 0x300) != 0) {
      FUN_14001cf80(lVar2,(ulonglong)pauVar9);
      return iVar27;
    }
    if (pauVar9 < *(undefined1 (**) [16])(lVar2 + 0x1f0)) {
      if (*(undefined1 (**) [16])(lVar2 + 0x1e0) <= pauVar9) {
        *(undefined8 *)*pauVar9 = *(undefined8 *)(lVar2 + 0x1d8);
        *(undefined1 (**) [16])(lVar2 + 0x1d8) = pauVar9;
        return iVar27;
      }
      if (*(undefined1 (**) [16])(lVar2 + 0x1e8) <= pauVar9) {
        *(undefined8 *)*pauVar9 = *(undefined8 *)(lVar2 + 0x1c8);
        *(undefined1 (**) [16])(lVar2 + 0x1c8) = pauVar9;
        return iVar27;
      }
    }
  }
  if (DAT_14011ca28 != 0) {
    iVar32 = (*DAT_14011ca60)(pauVar9);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar32;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(pauVar9);
  return iVar27;
}

