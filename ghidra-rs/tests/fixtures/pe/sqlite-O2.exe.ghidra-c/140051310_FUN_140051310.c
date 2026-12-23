
int FUN_140051310(longlong *param_1,uint param_2,double *param_3,double param_4)

{
  longlong lVar1;
  longlong *plVar2;
  undefined8 *puVar3;
  longlong lVar4;
  ushort uVar5;
  ushort uVar6;
  uint uVar7;
  uint uVar8;
  int iVar9;
  int iVar10;
  int iVar11;
  int iVar12;
  undefined8 uVar13;
  ulonglong uVar14;
  ulonglong uVar15;
  ulonglong uVar16;
  byte bVar17;
  uint uVar18;
  char *pcVar19;
  uint *puVar20;
  byte *pbVar21;
  uint *puVar22;
  uint uVar23;
  double *pdVar24;
  ulonglong uVar25;
  undefined8 uVar26;
  double dVar27;
  ushort *puVar28;
  int iVar29;
  longlong lVar30;
  longlong lVar31;
  bool bVar32;
  uint local_f8;
  double local_f0 [2];
  uint local_e0;
  ushort local_dc;
  ushort local_da;
  uint local_d4;
  int local_d0;
  uint local_cc;
  ulonglong local_c8;
  ulonglong local_c0;
  longlong local_b8;
  uint local_ac;
  int local_a8;
  int local_a4;
  double local_a0;
  ulonglong local_98;
  ulonglong local_90;
  byte *local_88;
  ulonglong local_80;
  double *local_78;
  longlong local_70;
  ushort *local_68;
  byte local_59;
  
  if (param_2 == 0) {
    return 0;
  }
  local_a0 = param_4;
  if (*(uint *)(param_1 + 3) <= param_2 - 1) {
    pcVar19 = "invalid page number %d";
LAB_140051382:
    FUN_1400511b0((longlong)param_1,(undefined1 (*) [16])pcVar19,(double)(ulonglong)param_2,param_4)
    ;
    return 0;
  }
  bVar17 = *(byte *)(param_1[2] + (ulonglong)(param_2 >> 3));
  if ((bVar17 >> (param_2 & 7) & 1) != 0) {
    pcVar19 = "2nd reference to page %d";
    goto LAB_140051382;
  }
  plVar2 = (longlong *)*param_1;
  lVar31 = param_1[5];
  lVar1 = param_1[6];
  uVar8 = *(uint *)(plVar2 + 7);
  if (*(int *)(param_1[0xc] + 0x198) != 0) {
    return 0;
  }
  *(byte *)(param_1[2] + (ulonglong)(param_2 >> 3)) = (byte)(1 << ((byte)param_2 & 7)) | bVar17;
  param_1[5] = (longlong)"Page %u: ";
  *(uint *)(param_1 + 6) = param_2;
  uVar26 = 0;
  local_78 = param_3;
  uVar7 = (**(code **)(*plVar2 + 0x108))(*plVar2,param_2,local_f0);
  if (uVar7 != 0) {
    FUN_1400511b0((longlong)param_1,(undefined1 (*) [16])"unable to get the page. error code=%d",
                  (double)(ulonglong)uVar7,uVar26);
    iVar10 = -1;
    goto LAB_1400514de;
  }
  pbVar21 = *(byte **)((longlong)local_f0[0] + 0x10);
  if (param_2 != *(uint *)(pbVar21 + 4)) {
    *(undefined8 *)(pbVar21 + 0x50) = *(undefined8 *)((longlong)local_f0[0] + 8);
    *(double *)(pbVar21 + 0x70) = local_f0[0];
    *(longlong **)(pbVar21 + 0x48) = plVar2;
    *(uint *)(pbVar21 + 4) = param_2;
    bVar17 = 100;
    if (param_2 != 1) {
      bVar17 = 0;
    }
    pbVar21[9] = bVar17;
  }
  bVar17 = *pbVar21;
  *pbVar21 = 0;
  local_90 = (ulonglong)uVar8;
  uVar13 = FUN_140028e20(pbVar21);
  uVar8 = (uint)uVar13;
  if (uVar8 == 0) {
    local_59 = bVar17;
    uVar8 = FUN_140047f50((longlong)pbVar21);
    uVar16 = local_90;
    if (uVar8 != 0) {
      pcVar19 = "free space corruption";
      goto LAB_14005147b;
    }
    local_b8 = *(longlong *)(pbVar21 + 0x50);
    local_c8 = (ulonglong)pbVar21[9];
    param_1[5] = (longlong)"On tree page %u cell %d: ";
    uVar8 = CONCAT11(*(undefined1 *)(local_b8 + 5 + local_c8),
                     *(undefined1 *)(local_b8 + 6 + local_c8)) - 1;
    local_c0 = (ulonglong)*(byte *)(local_b8 + 3 + local_c8) << 8;
    bVar17 = *(byte *)(local_b8 + 4 + local_c8);
    iVar9 = (int)local_c0 + (uint)bVar17;
    lVar30 = local_c8 - (uint)pbVar21[8] * 4;
    local_88 = pbVar21;
    local_70 = lVar31;
    if (pbVar21[8] == 0) {
      local_68 = (ushort *)CONCAT44(local_68._4_4_,uVar8);
      uVar8 = *(uint *)(local_b8 + 8 + local_c8);
      uVar8 = uVar8 >> 0x18 | (uVar8 & 0xff0000) >> 8 | (uVar8 & 0xff00) << 8 | uVar8 << 0x18;
      if (*(char *)((longlong)plVar2 + 0x21) != '\0') {
        param_1[5] = (longlong)"On page %u at right child: ";
        FUN_140051270(param_1,uVar8,5,param_2);
      }
      iVar10 = FUN_140051310(param_1,uVar8,&local_a0,param_4);
      puVar22 = (uint *)0x0;
      iVar12 = 0;
      uVar8 = (uint)local_68;
    }
    else {
      puVar22 = (uint *)param_1[0xb];
      *puVar22 = 0;
      iVar10 = -1;
      iVar12 = 1;
    }
    iVar29 = (int)uVar16;
    lVar30 = lVar30 + 0xc;
    local_80 = (ulonglong)(uVar8 & 0xffff);
    uVar14 = (ulonglong)local_59;
    lVar31 = local_70;
    if (iVar9 == 0) {
      *local_78 = local_a0;
      param_1[5] = 0;
LAB_1400518ee:
      lVar4 = local_b8;
      if (*(int *)((longlong)param_1 + 0x1c) < 1) {
        pbVar21 = local_88;
      }
      else {
        if (local_88[8] == 0) {
          puVar22 = (uint *)param_1[0xb];
          *puVar22 = 0;
          if (iVar9 != 0) {
            local_f8 = (uint)bVar17;
            uVar16 = (ulonglong)((uint)local_c0 | local_f8);
            lVar30 = lVar30 + local_b8;
            do {
              uVar5 = *(ushort *)(lVar30 + -2 + uVar16 * 2);
              uVar5 = uVar5 << 8 | uVar5 >> 8;
              local_c0 = uVar16;
              uVar6 = (**(code **)(local_88 + 0x78))(local_88,lVar4 + (ulonglong)uVar5);
              uVar8 = *puVar22 + 1;
              *puVar22 = uVar8;
              puVar22[uVar8] = ((uint)uVar5 + (uint)uVar6) - 1 | (uint)uVar5 << 0x10;
              uVar16 = (ulonglong)uVar8;
              while (uVar8 = uVar8 >> 1, uVar8 != 0) {
                uVar7 = puVar22[uVar8];
                if (uVar7 <= puVar22[uVar16]) break;
                puVar22[uVar8] = puVar22[uVar16];
                puVar22[uVar16] = uVar7;
                uVar16 = (ulonglong)uVar8;
              }
              uVar16 = local_c0 - 1;
            } while (1 < (longlong)local_c0);
          }
        }
        uVar5 = *(ushort *)(lVar4 + 1 + local_c8);
        for (uVar5 = uVar5 << 8 | uVar5 >> 8; uVar5 != 0; uVar5 = uVar5 << 8 | uVar5 >> 8) {
          uVar6 = *(ushort *)(lVar4 + 2 + (ulonglong)uVar5);
          uVar8 = *puVar22 + 1;
          *puVar22 = uVar8;
          puVar22[uVar8] =
               ((uint)(ushort)(uVar6 << 8 | uVar6 >> 8) + (uint)uVar5) - 1 | (uint)uVar5 << 0x10;
          uVar16 = (ulonglong)uVar8;
          while (uVar8 = uVar8 >> 1, uVar8 != 0) {
            uVar7 = puVar22[uVar8];
            if (uVar7 <= puVar22[uVar16]) break;
            puVar22[uVar8] = puVar22[uVar16];
            puVar22[uVar16] = uVar7;
            uVar16 = (ulonglong)uVar8;
          }
          uVar5 = *(ushort *)(lVar4 + (ulonglong)uVar5);
        }
        uVar8 = *puVar22;
        iVar9 = 0;
        if (uVar8 == 0) {
          uVar7 = (uint)local_80;
        }
        else {
          uVar16 = local_80 & 0xffffffff;
          do {
            uVar7 = puVar22[1];
            puVar22[1] = puVar22[uVar8];
            puVar22[uVar8] = 0xffffffff;
            bVar32 = 2 < uVar8;
            uVar8 = uVar8 - 1;
            *puVar22 = uVar8;
            if (bVar32) {
              uVar18 = puVar22[1];
              uVar14 = (ulonglong)((puVar22[3] < puVar22[2]) + 2);
              uVar23 = puVar22[uVar14];
              if (uVar23 <= uVar18) {
                uVar15 = 1;
                do {
                  uVar25 = uVar14;
                  puVar22[uVar15] = uVar23;
                  puVar22[uVar25] = uVar18;
                  uVar23 = (int)uVar25 * 2;
                  uVar8 = *puVar22;
                  if (uVar8 < uVar23) break;
                  uVar14 = (ulonglong)(uVar23 | 1);
                  if (puVar22[uVar23] <= puVar22[uVar14]) {
                    uVar14 = (ulonglong)uVar23;
                  }
                  uVar23 = puVar22[uVar14];
                  uVar15 = uVar25;
                } while (uVar23 <= uVar18);
              }
            }
            uVar18 = (uint)uVar16 & 0xffff;
            uVar23 = uVar7 >> 0x10;
            if (uVar23 <= uVar18) {
              FUN_1400511b0((longlong)param_1,
                            (undefined1 (*) [16])"Multiple uses for byte %u of page %u",
                            (double)(ulonglong)uVar23,(ulonglong)param_2);
              uVar7 = (uint)uVar16;
              if (*puVar22 != 0) goto LAB_140051b5b;
              break;
            }
            iVar9 = iVar9 + ~uVar18 + uVar23;
            uVar16 = (ulonglong)uVar7;
          } while (uVar8 != 0);
        }
        uVar8 = iVar29 + (~uVar7 | 0xffff0000) + iVar9;
        bVar17 = *(byte *)(local_b8 + 7 + local_c8);
        if (uVar8 != bVar17) {
          FUN_1400511b0((longlong)param_1,
                        (undefined1 (*) [16])"Fragmentation of %d bytes reported as %d on page %u",
                        (double)(ulonglong)uVar8,(ulonglong)bVar17);
        }
LAB_140051b5b:
        pbVar21 = local_88;
        lVar31 = local_70;
      }
    }
    else {
      local_d4 = (uVar8 & 0xffff) + 1;
      puVar28 = (ushort *)(((int)lVar30 + iVar9 * 2 + -2) + local_b8);
      iVar11 = (int)local_c0 + (uint)bVar17;
      local_ac = iVar29 - 4;
      local_d0 = iVar29 + -5;
      local_a8 = 1;
      local_a4 = iVar12;
      do {
        pbVar21 = local_88;
        iVar29 = (int)uVar16;
        uVar8 = iVar11 - 1;
        if (*(int *)((longlong)param_1 + 0x1c) == 0) break;
        *(uint *)((longlong)param_1 + 0x34) = uVar8;
        uVar5 = *puVar28 << 8 | *puVar28 >> 8;
        uVar7 = (uint)uVar5;
        local_98 = (ulonglong)uVar8;
        local_68 = puVar28;
        if (local_ac < uVar5 || (uint)uVar5 <= (uint)local_80) {
          FUN_1400511b0((longlong)param_1,(undefined1 (*) [16])"Offset %d out of range %d..%d",
                        (double)(ulonglong)uVar7,(ulonglong)local_d4);
          local_a8 = 0;
          uVar16 = local_90;
LAB_14005189c:
        }
        else {
          puVar20 = (uint *)((ulonglong)uVar7 + local_b8);
          pdVar24 = local_f0;
          (**(code **)(local_88 + 0x80))(local_88);
          if ((uint)local_90 < local_da + uVar7) {
            FUN_1400511b0((longlong)param_1,(undefined1 (*) [16])"Extends off end of page",
                          (double)pdVar24,uVar14);
            local_a8 = 0;
            uVar16 = local_90;
            lVar31 = local_70;
            goto LAB_14005189c;
          }
          if (pbVar21[1] != 0) {
            if (local_a4 == 0) {
              if ((longlong)local_a0 <= (longlong)local_f0[0]) goto LAB_14005170e;
            }
            else if ((longlong)local_a0 < (longlong)local_f0[0]) {
LAB_14005170e:
              FUN_1400511b0((longlong)param_1,(undefined1 (*) [16])"Rowid %lld out of order",
                            local_f0[0],uVar14);
            }
            local_a4 = 0;
            local_a0 = local_f0[0];
          }
          if (local_dc < local_e0) {
            iVar12 = local_e0 + local_d0;
            uVar7 = (uint)local_dc;
            uVar16 = (ulonglong)local_ac;
            uVar8 = *(uint *)((longlong)puVar20 + ((ulonglong)local_da - 4));
            uVar8 = uVar8 >> 0x18 | (uVar8 & 0xff0000) >> 8 | (uVar8 & 0xff00) << 8 | uVar8 << 0x18;
            if (*(char *)((longlong)plVar2 + 0x21) != '\0') {
              local_cc = uVar8;
              FUN_140051270(param_1,uVar8,3,param_2);
              uVar8 = local_cc;
            }
            FUN_140050d10(param_1,0,uVar8,(uint *)((iVar12 - uVar7) / uVar16));
          }
          if (local_88[8] == 0) {
            uVar8 = *puVar20;
            uVar8 = uVar8 >> 0x18 | (uVar8 & 0xff0000) >> 8 | (uVar8 & 0xff00) << 8 | uVar8 << 0x18;
            if (*(char *)((longlong)plVar2 + 0x21) != '\0') {
              FUN_140051270(param_1,uVar8,5,param_2);
            }
            pdVar24 = &local_a0;
            dVar27 = local_a0;
            iVar12 = FUN_140051310(param_1,uVar8,pdVar24,local_a0);
            uVar16 = local_90;
            local_a4 = 0;
            if (iVar12 == iVar10) {
              iVar12 = iVar10;
            }
            else {
              FUN_1400511b0((longlong)param_1,(undefined1 (*) [16])"Child page depth differs",
                            (double)pdVar24,dVar27);
            }
            lVar31 = local_70;
            iVar10 = iVar12;
            goto LAB_14005189c;
          }
          uVar8 = *puVar22 + 1;
          uVar14 = (ulonglong)uVar8;
          *puVar22 = uVar8;
          puVar22[uVar14] = ((uint)local_da + (uint)uVar5) - 1 | (uint)uVar5 << 0x10;
          uVar8 = uVar8 >> 1;
          uVar16 = local_90;
          lVar31 = local_70;
          if (uVar8 != 0) {
            do {
              uVar15 = (ulonglong)uVar8;
              uVar7 = puVar22[uVar8];
              if (uVar7 <= puVar22[uVar14]) break;
              puVar22[uVar8] = puVar22[uVar14];
              puVar22[uVar14] = uVar7;
              uVar8 = uVar8 >> 1;
              uVar14 = uVar15;
            } while (uVar8 != 0);
            goto LAB_14005189c;
          }
        }
        iVar29 = (int)uVar16;
        uVar14 = (ulonglong)local_59;
        puVar28 = local_68 + -1;
        iVar11 = (int)local_98;
      } while (0 < iVar11);
      *local_78 = local_a0;
      param_1[5] = 0;
      if (local_a8 != 0) {
        goto LAB_1400518ee;
      }
      *local_88 = (byte)uVar14;
      pbVar21 = local_88;
    }
  }
  else {
    pcVar19 = "btreeInitPage() returns error code %d";
LAB_14005147b:
    FUN_1400511b0((longlong)param_1,(undefined1 (*) [16])pcVar19,(double)(ulonglong)uVar8,uVar26);
    iVar10 = -1;
  }
  puVar3 = *(undefined8 **)(pbVar21 + 0x70);
  if ((*(byte *)((longlong)puVar3 + 0x34) & 0x20) == 0) {
    FUN_1400208a0(puVar3);
  }
  else {
    lVar30 = puVar3[5];
    *(int *)(lVar30 + 0x98) = *(int *)(lVar30 + 0x98) + -1;
    puVar3[4] = *(undefined8 *)(lVar30 + 0xa8);
    *(undefined8 **)(lVar30 + 0xa8) = puVar3;
    (**(code **)(**(longlong **)(lVar30 + 0x48) + 0x90))
              (*(longlong **)(lVar30 + 0x48),
               (ulonglong)(*(int *)(puVar3 + 6) - 1) * *(longlong *)(lVar30 + 0xc0),puVar3[1]);
  }
LAB_1400514de:
  param_1[5] = lVar31;
  param_1[6] = lVar1;
  return iVar10 + 1;
}

