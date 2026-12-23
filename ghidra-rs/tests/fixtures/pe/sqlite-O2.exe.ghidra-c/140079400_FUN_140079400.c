
void FUN_140079400(ulonglong *param_1,longlong *param_2,undefined8 param_3,undefined8 param_4)

{
  undefined1 uVar1;
  longlong *plVar2;
  int *piVar3;
  longlong lVar4;
  byte bVar5;
  int iVar6;
  int iVar7;
  int iVar8;
  undefined8 uVar9;
  char *pcVar10;
  undefined1 (*pauVar11) [16];
  longlong lVar12;
  longlong lVar13;
  byte *pbVar14;
  longlong *plVar15;
  char cVar16;
  byte bVar17;
  undefined1 *puVar18;
  byte *pbVar19;
  ulonglong uVar20;
  undefined8 uVar21;
  int iVar22;
  undefined8 uVar23;
  ulonglong *puVar24;
  uint uVar25;
  undefined4 uVar26;
  uint uVar27;
  ulonglong uVar28;
  undefined4 uVar29;
  ulonglong uVar30;
  byte *pbVar31;
  ulonglong uVar32;
  int local_a4;
  int local_a0;
  int local_9c;
  ulonglong local_98;
  undefined1 (*local_90) [16];
  byte *local_88;
  ulonglong local_80;
  int local_74;
  int local_70;
  uint local_6c;
  ulonglong local_68;
  ulonglong local_60;
  longlong *local_58;
  uint local_50;
  uint local_4c;
  int local_48;
  int local_44;
  
  local_74 = 0;
  local_6c = 0;
  uVar1 = *(undefined1 *)((longlong)param_1 + 0x23);
  pbVar31 = (byte *)param_2[2];
  uVar21 = param_3;
  uVar23 = param_4;
  uVar9 = FUN_14007d200((longlong *)param_1,(longlong)param_2);
  if ((int)uVar9 != 0) {
    return;
  }
  local_88 = FUN_14007d2d0((longlong *)param_1,(longlong)param_2,uVar21,uVar23);
  pcVar10 = (char *)param_2[2];
  cVar16 = *pcVar10;
  if (cVar16 == -0x51) {
    cVar16 = pcVar10[2];
  }
  if (cVar16 == -0x50) {
LAB_140079493:
    uVar20 = (ulonglong)**(uint **)(pcVar10 + 0x20);
  }
  else {
    uVar20 = 1;
    if (cVar16 == -0x77) {
      pcVar10 = *(char **)(pcVar10 + 0x20);
      goto LAB_140079493;
    }
  }
  uVar32 = (longlong)(int)uVar20 * 5 + 1;
  local_48 = (int)param_3;
  local_44 = (int)param_4;
  local_58 = param_2;
  if (*param_1 == 0) {
    pauVar11 = (undefined1 (*) [16])FUN_140002c10(uVar32);
  }
  else {
    pauVar11 = (undefined1 (*) [16])FUN_14001cfd0(*param_1,uVar32);
  }
  local_68 = uVar20;
  if (pauVar11 != (undefined1 (*) [16])0x0) {
    FUN_1400d1de0(pauVar11,0,uVar32);
  }
  plVar15 = local_58;
  uVar20 = *param_1;
  local_90 = pauVar11;
  if (*(char *)(uVar20 + 99) == '\0') {
    plVar2 = (longlong *)param_1[2];
    puVar24 = (ulonglong *)&local_74;
    if (local_48 == local_44) {
      puVar24 = (ulonglong *)0x0;
    }
    local_4c = FUN_14007d450(param_1,(longlong)local_58,(uint *)0x3,puVar24,(longlong)pauVar11,
                             &local_6c);
    uVar20 = local_68;
    *(undefined1 *)((longlong)param_1 + 0x23) = 0;
    bVar5 = *pbVar31;
    bVar17 = bVar5;
    if (bVar5 == 0xaf) {
      bVar17 = pbVar31[2];
    }
    pbVar14 = pbVar31;
    if (bVar17 == 0xb0) {
LAB_14007955e:
      uVar27 = **(uint **)(pbVar14 + 0x20);
      if ((ulonglong)uVar27 == 1) goto LAB_14007956f;
      local_a4 = 0;
      if (bVar5 == 0x89) {
        local_50 = FUN_140078d80((longlong *)param_1,(char *)pbVar31);
        goto LAB_14007957e;
      }
      uVar25 = (uint)param_1[7];
      local_50 = uVar25 + 1;
      *(uint *)(param_1 + 7) = uVar25 + uVar27;
      if (0 < (int)uVar27) {
        lVar12 = 0;
        do {
          uVar25 = uVar25 + 1;
          FUN_140080140((longlong *)param_1,*(byte **)(*(longlong *)(pbVar31 + 0x20) + 8 + lVar12),
                        uVar25);
          lVar12 = lVar12 + 0x20;
        } while ((ulonglong)uVar27 * 0x20 != lVar12);
      }
      uVar20 = local_68;
      plVar15 = local_58;
    }
    else {
      if (bVar17 == 0x89) {
        pbVar14 = *(byte **)(pbVar31 + 0x20);
        goto LAB_14007955e;
      }
LAB_14007956f:
      local_50 = FUN_140077c70((longlong *)param_1,pbVar31,&local_a4);
LAB_14007957e:
    }
    uVar27 = local_50;
    *(undefined1 *)((longlong)param_1 + 0x23) = uVar1;
    iVar6 = (int)uVar20;
    if (iVar6 < 1) {
      uVar32 = 0;
LAB_1400795bf:
      uVar28 = (ulonglong)local_50;
      if ((int)uVar32 != iVar6) {
        if (iVar6 == 1) {
          if (*(char *)((longlong)param_1 + 0x1f) == '\0') {
            uVar25 = (int)param_1[7] + 1;
            uVar28 = (ulonglong)uVar25;
            *(uint *)(param_1 + 7) = uVar25;
          }
          else {
            bVar5 = *(char *)((longlong)param_1 + 0x1f) - 1;
            *(byte *)((longlong)param_1 + 0x1f) = bVar5;
            uVar28 = (ulonglong)*(uint *)((longlong)param_1 + (ulonglong)bVar5 * 4 + 200);
          }
        }
        else {
          if ((int)param_1[5] < iVar6) {
            uVar25 = (int)param_1[7] + 1;
            *(int *)(param_1 + 7) = (int)param_1[7] + iVar6;
          }
          else {
            uVar25 = *(uint *)((longlong)param_1 + 0x2c);
            *(uint *)((longlong)param_1 + 0x2c) = uVar25 + iVar6;
            *(int *)(param_1 + 5) = (int)param_1[5] - iVar6;
          }
          uVar28 = (ulonglong)uVar25;
          if (iVar6 < 1) goto LAB_140079755;
        }
        uVar32 = 0;
        do {
          iVar22 = *(int *)(*local_90 + uVar32 * 4) + (int)uVar28;
          iVar6 = (int)plVar2[0x13];
          lVar12 = (longlong)iVar6;
          if (iVar6 < *(int *)((longlong)plVar2 + 0x9c)) {
            *(int *)(plVar2 + 0x13) = iVar6 + 1;
            lVar13 = plVar2[0x12];
            *(undefined4 *)(lVar13 + lVar12 * 0x18) = 0x4e;
            *(uint *)(lVar13 + 4 + lVar12 * 0x18) = uVar27 + (int)uVar32;
            *(int *)(lVar13 + 8 + lVar12 * 0x18) = iVar22;
            *(undefined4 *)(lVar13 + 0xc + lVar12 * 0x18) = 0;
            *(undefined8 *)(lVar13 + 0x10 + lVar12 * 0x18) = 0;
          }
          else {
            FUN_1400535b0((longlong)plVar2,0x4e,uVar27 + (int)uVar32,iVar22,0);
          }
          uVar32 = uVar32 + 1;
        } while ((uVar20 & 0xffffffff) != uVar32);
        iVar6 = (int)local_68;
        plVar15 = local_58;
      }
    }
    else {
      uVar32 = 0;
      do {
        if (uVar32 != *(uint *)(*local_90 + uVar32 * 4)) goto LAB_1400795bf;
        uVar32 = uVar32 + 1;
      } while ((uVar20 & 0xffffffff) != uVar32);
      uVar28 = (ulonglong)local_50;
    }
LAB_140079755:
    iVar22 = local_48;
    local_60 = uVar28;
    if (local_4c == 5) {
      local_80 = (ulonglong)*(uint *)((longlong)param_1 + 0x44);
      iVar6 = *(uint *)((longlong)param_1 + 0x44) - 1;
      local_68 = CONCAT44(local_68._4_4_,iVar6);
      *(int *)((longlong)param_1 + 0x44) = iVar6;
      piVar3 = (int *)plVar15[4];
      local_58 = FUN_140055ee0(param_1,(byte *)plVar15[2]);
      iVar6 = 0;
      if (iVar22 != local_44) {
        if (*(char *)((longlong)param_1 + 0x1f) == '\0') {
          iVar6 = (int)param_1[7] + 1;
          *(int *)(param_1 + 7) = iVar6;
        }
        else {
          bVar5 = *(char *)((longlong)param_1 + 0x1f) - 1;
          *(byte *)((longlong)param_1 + 0x1f) = bVar5;
          iVar6 = *(int *)((longlong)param_1 + (ulonglong)bVar5 * 4 + 200);
        }
        iVar7 = (int)plVar2[0x13];
        lVar12 = (longlong)iVar7;
        uVar26 = (undefined4)local_60;
        if (iVar7 < *(int *)((longlong)plVar2 + 0x9c)) {
          *(int *)(plVar2 + 0x13) = iVar7 + 1;
          lVar13 = plVar2[0x12];
          *(undefined4 *)(lVar13 + lVar12 * 0x18) = 0x66;
          *(undefined4 *)(lVar13 + 4 + lVar12 * 0x18) = uVar26;
          *(undefined4 *)(lVar13 + 8 + lVar12 * 0x18) = uVar26;
          *(int *)(lVar13 + 0xc + lVar12 * 0x18) = iVar6;
          *(undefined8 *)(lVar13 + 0x10 + lVar12 * 0x18) = 0;
        }
        else {
          FUN_1400535b0((longlong)plVar2,0x66,uVar26,uVar26,iVar6);
        }
      }
      if (0 < *piVar3) {
        lVar12 = 0;
        do {
          iVar8 = FUN_140077c70((longlong *)param_1,*(byte **)(piVar3 + lVar12 * 8 + 2),&local_a0);
          iVar7 = (int)local_60;
          if (iVar6 != 0) {
            pbVar31 = (byte *)(piVar3 + lVar12 * 8 + 2);
            while( true ) {
              pbVar31 = *(byte **)pbVar31;
              bVar5 = *pbVar31;
              if (1 < bVar5 - 0xac) break;
              pbVar31 = pbVar31 + 0x10;
            }
            if (bVar5 == 0xaf) {
              bVar5 = pbVar31[2];
            }
            if (((2 < bVar5 - 0x98) && (bVar5 != 0x74)) &&
               (((bVar5 != 0xa6 ||
                 (((pbVar31[6] & 0x10) != 0 || (*(longlong *)(pbVar31 + 0x40) == 0)))) ||
                ((-1 < (longlong)*(short *)(pbVar31 + 0x30) &&
                 ((lVar13 = *(longlong *)(*(longlong *)(pbVar31 + 0x40) + 8), lVar13 != 0 &&
                  ((*(byte *)(lVar13 + 8 + (longlong)*(short *)(pbVar31 + 0x30) * 0x18) & 0xf) == 0)
                  ))))))) {
              iVar22 = (int)plVar2[0x13];
              lVar13 = (longlong)iVar22;
              if (iVar22 < *(int *)((longlong)plVar2 + 0x9c)) {
                *(int *)(plVar2 + 0x13) = iVar22 + 1;
                lVar4 = plVar2[0x12];
                *(undefined4 *)(lVar4 + lVar13 * 0x18) = 0x66;
                *(int *)(lVar4 + 4 + lVar13 * 0x18) = iVar6;
                *(int *)(lVar4 + 8 + lVar13 * 0x18) = iVar8;
                *(int *)(lVar4 + 0xc + lVar13 * 0x18) = iVar6;
                *(undefined8 *)(lVar4 + 0x10 + lVar13 * 0x18) = 0;
              }
              else {
                FUN_1400535b0((longlong)plVar2,0x66,iVar6,iVar8,iVar6);
                iVar7 = (int)local_60;
              }
            }
          }
          iVar22 = local_48;
          if (local_a0 != 0) {
            bVar5 = *(byte *)((longlong)param_1 + 0x1f);
            if ((ulonglong)bVar5 < 8) {
              *(byte *)((longlong)param_1 + 0x1f) = bVar5 + 1;
              *(int *)((longlong)param_1 + (ulonglong)bVar5 * 4 + 200) = local_a0;
            }
          }
          if ((local_48 == local_44) && ((longlong)*piVar3 + -1 <= lVar12)) {
            FUN_140073cc0(plVar2,(iVar7 != iVar8) * '\x02' + '2',iVar7,local_48,iVar8,local_58,
                          0xfffffffe);
            uVar27 = *(uint *)(plVar2 + 0x13);
            if (0 < (int)uVar27) {
              bVar5 = *local_88 | 0x10;
              goto LAB_140079a71;
            }
          }
          else {
            FUN_140073cc0(plVar2,(iVar7 != iVar8) * '\x02' + '3',iVar7,(int)local_68,iVar8,local_58,
                          0xfffffffe);
            uVar27 = *(uint *)(plVar2 + 0x13);
            if (0 < (int)uVar27) {
              bVar5 = *local_88;
LAB_140079a71:
              *(short *)(plVar2[0x12] + -0x16 + (ulonglong)uVar27 * 0x18) = (short)(char)bVar5;
            }
          }
          lVar12 = lVar12 + 1;
        } while (lVar12 < *piVar3);
      }
      uVar20 = local_80;
      if (iVar6 != 0) {
        iVar7 = (int)plVar2[0x13];
        lVar12 = (longlong)iVar7;
        if (iVar7 < *(int *)((longlong)plVar2 + 0x9c)) {
          *(int *)(plVar2 + 0x13) = iVar7 + 1;
          lVar13 = plVar2[0x12];
          *(undefined4 *)(lVar13 + lVar12 * 0x18) = 0x32;
          *(int *)(lVar13 + 4 + lVar12 * 0x18) = iVar6;
          *(int *)(lVar13 + 8 + lVar12 * 0x18) = local_44;
          *(undefined4 *)(lVar13 + 0xc + lVar12 * 0x18) = 0;
          *(undefined8 *)(lVar13 + 0x10 + lVar12 * 0x18) = 0;
        }
        else {
          FUN_1400535b0((longlong)plVar2,0x32,iVar6,local_44,0);
        }
        iVar7 = (int)plVar2[0x13];
        lVar12 = (longlong)iVar7;
        if (iVar7 < *(int *)((longlong)plVar2 + 0x9c)) {
          *(int *)(plVar2 + 0x13) = iVar7 + 1;
          lVar13 = plVar2[0x12];
          *(undefined8 *)(lVar13 + lVar12 * 0x18) = 0xb;
          *(int *)(lVar13 + 8 + lVar12 * 0x18) = iVar22;
          *(undefined4 *)(lVar13 + 0xc + lVar12 * 0x18) = 0;
          *(undefined8 *)(lVar13 + 0x10 + lVar12 * 0x18) = 0;
        }
        else {
          FUN_1400535b0((longlong)plVar2,0xb,0,iVar22,0);
        }
      }
      plVar15 = (longlong *)plVar2[3];
      if (*(int *)((longlong)plVar15 + 0x44) + (int)plVar15[9] < 0) {
        FUN_14007fcb0(plVar15,(longlong)plVar2,-(int)uVar20);
      }
      else {
        *(int *)(plVar15[10] + (longlong)-(int)uVar20 * 4) = (int)plVar2[0x13];
      }
      uVar28 = local_60;
      if (iVar6 != 0) {
        bVar5 = *(byte *)((longlong)param_1 + 0x1f);
        if ((ulonglong)bVar5 < 8) {
          *(byte *)((longlong)param_1 + 0x1f) = bVar5 + 1;
          *(int *)((longlong)param_1 + (ulonglong)bVar5 * 4 + 200) = iVar6;
        }
      }
    }
    else {
      iVar7 = 0;
      if (local_48 != local_44) {
        iVar7 = *(int *)((longlong)param_1 + 0x44) + -1;
        *(int *)((longlong)param_1 + 0x44) = iVar7;
        iVar22 = iVar7;
      }
      if ((int)param_1[6] == 0) {
        local_98 = CONCAT44(local_98._4_4_,iVar7);
        local_80 = uVar28;
        if (0 < iVar6) {
          uVar32 = local_68 & 0xffffffff;
          uVar30 = 0;
          do {
            pbVar14 = (byte *)local_58[2];
            bVar5 = *pbVar14;
            bVar17 = bVar5;
            if (bVar5 == 0xaf) {
              bVar17 = pbVar14[2];
            }
            pbVar19 = pbVar14;
            if (bVar17 == 0xb0) {
LAB_14007986a:
              if (1 < **(int **)(pbVar19 + 0x20)) {
                if ((bVar5 == 0x89) || (pbVar14[2] == 0x89)) {
                  pbVar14 = *(byte **)(pbVar14 + 0x20);
                }
                pbVar14 = *(byte **)(*(longlong *)(pbVar14 + 0x20) + 8 + uVar30 * 0x20);
              }
            }
            else if (bVar17 == 0x89) {
              pbVar19 = *(byte **)(pbVar14 + 0x20);
              goto LAB_14007986a;
            }
            uVar20 = *param_1;
            if (*(char *)(uVar20 + 99) != '\0') goto LAB_14007a0af;
            for (; bVar5 = *pbVar14, bVar5 - 0xac < 2; pbVar14 = *(byte **)(pbVar14 + 0x10)) {
            }
            if (bVar5 == 0xaf) {
              bVar5 = pbVar14[2];
            }
            if ((2 < bVar5 - 0x98) && (bVar5 != 0x74)) {
              if ((bVar5 == 0xa6) &&
                 (((pbVar14[6] & 0x10) == 0 && (*(longlong *)(pbVar14 + 0x40) != 0)))) {
                if (-1 < (longlong)*(short *)(pbVar14 + 0x30)) {
                  lVar12 = *(longlong *)(*(longlong *)(pbVar14 + 0x40) + 8);
                  if ((lVar12 != 0) &&
                     ((*(byte *)(lVar12 + 8 + (longlong)*(short *)(pbVar14 + 0x30) * 0x18) & 0xf) ==
                      0)) goto LAB_140079928;
                }
              }
              else {
LAB_140079928:
                iVar7 = (int)local_80 + (int)uVar30;
                iVar6 = (int)plVar2[0x13];
                lVar12 = (longlong)iVar6;
                if (iVar6 < *(int *)((longlong)plVar2 + 0x9c)) {
                  *(int *)(plVar2 + 0x13) = iVar6 + 1;
                  lVar13 = plVar2[0x12];
                  *(undefined4 *)(lVar13 + lVar12 * 0x18) = 0x32;
                  *(int *)(lVar13 + 4 + lVar12 * 0x18) = iVar7;
                  *(int *)(lVar13 + 8 + lVar12 * 0x18) = iVar22;
                  *(undefined4 *)(lVar13 + 0xc + lVar12 * 0x18) = 0;
                  *(undefined8 *)(lVar13 + 0x10 + lVar12 * 0x18) = 0;
                }
                else {
                  FUN_1400535b0((longlong)plVar2,0x32,iVar7,iVar22,0);
                  uVar28 = local_60;
                }
              }
            }
            uVar30 = uVar30 + 1;
          } while (uVar30 != uVar32);
        }
        iVar6 = local_48;
        uVar27 = local_6c;
        uVar26 = (undefined4)uVar28;
        if (local_4c == 1) {
          FUN_140053550((longlong)plVar2,0x20,local_6c,local_48,uVar26);
          local_70 = FUN_140073c50((longlong)plVar2,0xb);
        }
        else {
          uVar29 = (undefined4)local_68;
          FUN_140073cc0(plVar2,0x5e,uVar26,uVar29,0,(longlong *)local_88,uVar29);
          iVar6 = local_48;
          uVar27 = local_6c;
          if (local_48 == local_44) {
            FUN_140011af0(plVar2,0x1e,local_6c,local_48,uVar26,uVar29);
            goto LAB_14007a089;
          }
          local_70 = FUN_140011af0(plVar2,0x1f,local_6c,0,uVar26,uVar29);
        }
        iVar22 = local_44;
        if ((int)local_68 == 1 && local_74 != 0) {
          FUN_1400534d0((longlong)plVar2,0x33,local_74,iVar6);
        }
        if (iVar6 == iVar22) {
          FUN_140074180((longlong)plVar2,iVar6);
        }
        if ((uint)local_98 != 0) {
          FUN_14007a1f0((longlong)plVar2,(uint)local_98);
        }
        iVar7 = FUN_1400534d0((longlong)plVar2,0x26,uVar27,iVar6);
        if ((int)local_68 < 2) {
          local_58 = (longlong *)CONCAT44(local_58._4_4_,iVar6);
          if (0 < (int)local_68) goto LAB_140079e71;
LAB_14007a039:
          FUN_1400534d0((longlong)plVar2,0xb,0,iVar22);
        }
        else {
          iVar6 = *(int *)((longlong)param_1 + 0x44) + -1;
          local_58 = (longlong *)CONCAT44(local_58._4_4_,iVar6);
          *(int *)((longlong)param_1 + 0x44) = iVar6;
LAB_140079e71:
          local_98 = local_68 & 0xffffffff;
          lVar12 = 8;
          uVar20 = 0;
          local_9c = iVar7;
          local_4c = uVar27;
          do {
            if (*(char *)((longlong)param_1 + 0x1f) == '\0') {
              iVar6 = (int)param_1[7] + 1;
              *(int *)(param_1 + 7) = iVar6;
            }
            else {
              bVar5 = *(char *)((longlong)param_1 + 0x1f) - 1;
              *(byte *)((longlong)param_1 + 0x1f) = bVar5;
              iVar6 = *(int *)((longlong)param_1 + (ulonglong)bVar5 * 4 + 200);
            }
            bVar5 = *pbVar31;
            bVar17 = bVar5;
            if (bVar5 == 0xaf) {
              bVar17 = pbVar31[2];
            }
            pbVar14 = pbVar31;
            pbVar19 = pbVar31;
            if (bVar17 == 0xb0) {
LAB_140079eeb:
              if (1 < **(int **)(pbVar14 + 0x20)) {
                if ((bVar5 == 0x89) || (pbVar14 = pbVar31, pbVar31[2] == 0x89)) {
                  pbVar14 = *(byte **)(pbVar31 + 0x20);
                }
                pbVar19 = *(byte **)(*(longlong *)(pbVar14 + 0x20) + lVar12);
              }
            }
            else if (bVar17 == 0x89) {
              pbVar14 = *(byte **)(pbVar31 + 0x20);
              goto LAB_140079eeb;
            }
            plVar15 = FUN_140055ee0(param_1,pbVar19);
            iVar22 = (int)plVar2[0x13];
            lVar13 = (longlong)iVar22;
            iVar7 = (int)uVar20;
            if (iVar22 < *(int *)((longlong)plVar2 + 0x9c)) {
              *(int *)(plVar2 + 0x13) = iVar22 + 1;
              lVar4 = plVar2[0x12];
              *(undefined4 *)(lVar4 + lVar13 * 0x18) = 0x5c;
              *(uint *)(lVar4 + 4 + lVar13 * 0x18) = local_4c;
              *(int *)(lVar4 + 8 + lVar13 * 0x18) = iVar7;
              *(int *)(lVar4 + 0xc + lVar13 * 0x18) = iVar6;
              *(undefined8 *)(lVar4 + 0x10 + lVar13 * 0x18) = 0;
            }
            else {
              FUN_1400535b0((longlong)plVar2,0x5c,local_4c,iVar7,iVar6);
            }
            FUN_140073cc0(plVar2,0x34,(int)local_80 + iVar7,(uint)local_58,iVar6,plVar15,0xfffffffe)
            ;
            if (iVar6 != 0) {
              bVar5 = *(byte *)((longlong)param_1 + 0x1f);
              if ((ulonglong)bVar5 < 8) {
                *(byte *)((longlong)param_1 + 0x1f) = bVar5 + 1;
                *(int *)((longlong)param_1 + (ulonglong)bVar5 * 4 + 200) = iVar6;
              }
            }
            uVar20 = uVar20 + 1;
            lVar12 = lVar12 + 0x20;
          } while (local_98 != uVar20);
          FUN_1400534d0((longlong)plVar2,0xb,0,local_44);
          if (1 < (int)local_68) {
            FUN_14007a1f0((longlong)plVar2,(uint)local_58);
            FUN_1400534d0((longlong)plVar2,5,local_4c,local_9c + 1);
            iVar22 = local_48;
            goto LAB_14007a039;
          }
        }
        if (*(char *)(*plVar2 + 99) == '\0') {
          iVar6 = (int)plVar2[0x13] + -1;
          if (-1 < local_70) {
            iVar6 = local_70;
          }
          puVar18 = (undefined1 *)((longlong)iVar6 * 0x18 + plVar2[0x12]);
        }
        else {
          puVar18 = &DAT_14011eb68;
        }
        *(int *)(puVar18 + 8) = (int)plVar2[0x13];
        uVar28 = local_60;
      }
    }
LAB_14007a089:
    uVar27 = (uint)uVar28;
    if ((uVar27 != local_50) && (uVar27 != 0)) {
      bVar5 = *(byte *)((longlong)param_1 + 0x1f);
      if ((ulonglong)bVar5 < 8) {
        *(byte *)((longlong)param_1 + 0x1f) = bVar5 + 1;
        *(uint *)((longlong)param_1 + (ulonglong)bVar5 * 4 + 200) = uVar27;
      }
    }
    uVar20 = *param_1;
  }
LAB_14007a0af:
  pauVar11 = local_90;
  if (local_90 == (undefined1 (*) [16])0x0) goto LAB_14007a120;
  if (uVar20 != 0) {
    if (*(longlong *)(uVar20 + 0x300) != 0) {
      FUN_14001cf80(uVar20,(ulonglong)local_90);
      goto LAB_14007a120;
    }
    if (local_90 < *(undefined1 (**) [16])(uVar20 + 0x1f0)) {
      if (*(undefined1 (**) [16])(uVar20 + 0x1e0) <= local_90) {
        *(undefined8 *)*local_90 = *(undefined8 *)(uVar20 + 0x1d8);
        *(undefined1 (**) [16])(uVar20 + 0x1d8) = local_90;
        goto LAB_14007a120;
      }
      if (*(undefined1 (**) [16])(uVar20 + 0x1e8) <= local_90) {
        *(undefined8 *)*local_90 = *(undefined8 *)(uVar20 + 0x1c8);
        *(undefined1 (**) [16])(uVar20 + 0x1c8) = local_90;
        goto LAB_14007a120;
      }
    }
  }
  if (DAT_14011ca28 != 0) {
    iVar6 = (*DAT_14011ca60)(local_90);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar6;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(pauVar11);
LAB_14007a120:
  pbVar31 = local_88;
  if (local_88 == (byte *)0x0) {
    return;
  }
  uVar20 = *param_1;
  if (uVar20 != 0) {
    if (*(longlong *)(uVar20 + 0x300) != 0) {
      FUN_14001cf80(uVar20,(ulonglong)local_88);
      return;
    }
    if (local_88 < *(byte **)(uVar20 + 0x1f0)) {
      if (*(byte **)(uVar20 + 0x1e0) <= local_88) {
        *(undefined8 *)local_88 = *(undefined8 *)(uVar20 + 0x1d8);
        *(byte **)(uVar20 + 0x1d8) = local_88;
        return;
      }
      if (*(byte **)(uVar20 + 0x1e8) <= local_88) {
        *(undefined8 *)local_88 = *(undefined8 *)(uVar20 + 0x1c8);
        *(byte **)(uVar20 + 0x1c8) = local_88;
        return;
      }
    }
  }
  if (DAT_14011ca28 != 0) {
    iVar6 = (*DAT_14011ca60)(local_88);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar6;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(pbVar31);
  return;
}

