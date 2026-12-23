
void FUN_140059fa0(longlong *param_1,longlong *param_2,longlong *param_3,int param_4,int param_5,
                  int param_6,int param_7)

{
  int iVar1;
  longlong lVar2;
  byte bVar3;
  int iVar4;
  uint uVar5;
  int iVar6;
  undefined4 uVar7;
  byte *pbVar8;
  undefined8 uVar9;
  undefined8 *puVar10;
  longlong *plVar11;
  longlong lVar12;
  longlong lVar13;
  int iVar14;
  undefined1 *puVar15;
  char *pcVar16;
  longlong lVar17;
  byte bVar18;
  int iVar19;
  ulonglong uVar20;
  bool bVar21;
  uint local_48;
  
  lVar2 = *param_1;
  if (*(char *)(lVar2 + 0xc5) == '\0') {
    if ((int)param_3[1] == 0) goto LAB_14005a0b3;
    uVar20 = FUN_140080e80(lVar2,param_2);
    local_48 = (uint)uVar20;
    param_2 = param_3;
    if ((int)local_48 < 0) {
      FUN_1400117e0(param_1);
      return;
    }
joined_r0x00014005a081:
    if (param_4 != 0) {
      bVar21 = local_48 != 1;
      local_48 = 1;
      if ((bVar21) && ((int)param_3[1] != 0)) {
LAB_14005a0d8:
        FUN_1400117e0(param_1);
        return;
      }
    }
    if ((param_2 != (longlong *)0x0) &&
       (puVar10 = (undefined8 *)*param_2, puVar10 != (undefined8 *)0x0)) {
      uVar20 = (ulonglong)*(uint *)(param_2 + 1);
      pbVar8 = (byte *)FUN_14001cfd0(lVar2,uVar20 + 1);
      if (pbVar8 != (byte *)0x0) {
        FUN_1400d2d90((undefined8 *)pbVar8,puVar10,uVar20);
        pbVar8[uVar20] = 0;
        bVar18 = *pbVar8;
        if ((char)(&DAT_1400fd560)[bVar18] < '\0') {
          bVar3 = 0x5d;
          if (bVar18 != 0x5b) {
            bVar3 = bVar18;
          }
          iVar6 = 1;
          uVar20 = 0;
          do {
            bVar18 = pbVar8[iVar6];
            if (pbVar8[iVar6] == bVar3) {
              if (pbVar8[(longlong)iVar6 + 1] != bVar3) goto code_r0x00014005a189;
              iVar6 = iVar6 + 1;
              bVar18 = bVar3;
            }
            pbVar8[uVar20] = bVar18;
            uVar20 = uVar20 + 1;
            iVar6 = iVar6 + 1;
          } while( true );
        }
        goto LAB_14005a198;
      }
    }
    pbVar8 = (byte *)0x0;
    goto LAB_14005a198;
  }
  if (*(int *)(lVar2 + 0xc0) != 1) {
    if ((int)param_3[1] != 0) goto LAB_14005a0d8;
LAB_14005a0b3:
    local_48 = (uint)*(byte *)(lVar2 + 0xc4);
    goto joined_r0x00014005a081;
  }
  bVar18 = *(byte *)(lVar2 + 0xc4);
  local_48 = (uint)bVar18;
  uVar20 = (ulonglong)(local_48 == 1) * 5 + 0xe;
  pbVar8 = (byte *)FUN_14001cfd0(lVar2,uVar20);
  if (pbVar8 == (byte *)0x0) {
    lVar2 = param_2[1];
    param_1[0x1d] = *param_2;
    param_1[0x1e] = lVar2;
    return;
  }
  pcVar16 = "sqlite_master";
  if (bVar18 == 1) {
    pcVar16 = "sqlite_temp_master";
  }
  FUN_1400d2d90((undefined8 *)pbVar8,(undefined8 *)pcVar16,uVar20);
  lVar17 = param_2[1];
  param_1[0x1d] = *param_2;
  param_1[0x1e] = lVar17;
  goto LAB_14005a1c5;
code_r0x00014005a189:
  pbVar8[uVar20 & 0xffffffff] = 0;
LAB_14005a198:
  if ((3 < *(byte *)((longlong)param_1 + 0x10c)) || (*(byte *)((longlong)param_1 + 0x10c) == 2)) {
    if (*param_1 == 0) {
      puVar10 = (undefined8 *)FUN_140002c10(0x20);
    }
    else {
      puVar10 = FUN_14001cfd0(*param_1,0x20);
    }
    if (puVar10 != (undefined8 *)0x0) {
      puVar10[1] = 0;
      puVar10[2] = 0;
      puVar10[3] = 0;
      *puVar10 = pbVar8;
      lVar17 = param_2[1];
      puVar10[1] = *param_2;
      puVar10[2] = lVar17;
      puVar10[3] = param_1[0x31];
      param_1[0x31] = (longlong)puVar10;
    }
  }
  lVar17 = param_2[1];
  param_1[0x1d] = *param_2;
  param_1[0x1e] = lVar17;
  if (pbVar8 == (byte *)0x0) {
    return;
  }
LAB_14005a1c5:
  pcVar16 = "view";
  if (param_5 == 0) {
    pcVar16 = "table";
  }
  uVar9 = FUN_1400808a0(param_1,pbVar8,(longlong)pcVar16,(longlong)pbVar8);
  if ((int)uVar9 == 0) {
    if (*(char *)(lVar2 + 0xc4) == '\x01') {
      param_4 = 1;
    }
    lVar17 = (ulonglong)local_48 * 0x20;
    pcVar16 = "sqlite_master";
    if (param_4 == 1) {
      pcVar16 = "sqlite_temp_master";
    }
    uVar9 = *(undefined8 *)(*(longlong *)(lVar2 + 0x20) + lVar17);
    lVar13 = *param_1;
    if (((*(code **)(lVar13 + 0x1f8) == (code *)0x0) || (*(char *)(lVar13 + 0xc5) != '\0')) ||
       (*(char *)((longlong)param_1 + 0x10c) != '\0')) {
LAB_14005a282:
      if (param_6 == 0) {
        lVar13 = *param_1;
        if (((*(code **)(lVar13 + 0x1f8) != (code *)0x0) && (*(char *)(lVar13 + 0xc5) == '\0')) &&
           (*(char *)((longlong)param_1 + 0x10c) == '\0')) {
          uVar5 = (**(code **)(lVar13 + 0x1f8))
                            (*(undefined8 *)(lVar13 + 0x200),
                             (&DAT_14010475e)[(longlong)param_4 + (longlong)param_5 * 2],pbVar8,0,
                             uVar9,param_1[0x2a]);
          if (uVar5 == 1) goto LAB_14005a5d8;
          if ((uVar5 & 0xfffffffd) != 0) goto LAB_14005a61a;
          if (uVar5 != 0) goto LAB_14005a631;
        }
      }
      if (*(char *)((longlong)param_1 + 0x10c) == '\0') {
        lVar13 = *(longlong *)(*(longlong *)(lVar2 + 0x20) + lVar17);
        plVar11 = (longlong *)*param_1;
        if (*(char *)((longlong)plVar11 + 0xc5) != '\0') {
LAB_14005a4e6:
          lVar12 = FUN_14001a970(lVar2,pbVar8,lVar13);
          if (lVar12 == 0) {
            lVar13 = FUN_14004f0d0(lVar2,pbVar8,lVar13);
            if (lVar13 == 0) goto LAB_14005a299;
          }
          else if (param_7 != 0) {
            FUN_14007ec30(param_1,local_48);
            FUN_140080c30(param_1);
            goto LAB_14005a631;
          }
          FUN_1400117e0(param_1);
          goto LAB_14005a631;
        }
        uVar5 = FUN_14001a8c0(plVar11,(ulonglong *)(param_1 + 1));
        if (uVar5 == 0) {
          if (*(char *)((longlong)plVar11 + 0x6b) != '\0') {
            *(byte *)((longlong)plVar11 + 0x2c) = *(byte *)((longlong)plVar11 + 0x2c) | 0x10;
          }
          goto LAB_14005a4e6;
        }
        *(uint *)(param_1 + 3) = uVar5;
      }
      else {
LAB_14005a299:
        puVar10 = FUN_14001cfd0(lVar2,0x68);
        if (puVar10 != (undefined8 *)0x0) {
          puVar10[5] = 0;
          puVar10[6] = 0;
          puVar10[0xb] = 0;
          puVar10[0xc] = 0;
          puVar10[9] = 0;
          puVar10[10] = 0;
          puVar10[7] = 0;
          puVar10[8] = 0;
          puVar10[3] = 0;
          puVar10[4] = 0;
          puVar10[1] = 0;
          puVar10[2] = 0;
          *puVar10 = pbVar8;
          *(undefined2 *)((longlong)puVar10 + 0x34) = 0xffff;
          puVar10[0xc] = *(undefined8 *)(*(longlong *)(lVar2 + 0x20) + 0x18 + lVar17);
          *(undefined4 *)((longlong)puVar10 + 0x2c) = 1;
          *(undefined2 *)((longlong)puVar10 + 0x3a) = 200;
          param_1[0x27] = (longlong)puVar10;
          if (*(char *)(lVar2 + 0xc5) != '\0') {
            return;
          }
          plVar11 = (longlong *)FUN_140073ba0(param_1);
          if (plVar11 == (longlong *)0x0) {
            return;
          }
          FUN_140080d00(param_1,1,local_48);
          if (param_6 != 0) {
            FUN_140073c50((longlong)plVar11,0xa8);
          }
          iVar19 = (int)param_1[7];
          iVar6 = iVar19 + 1;
          *(int *)(param_1 + 0xf) = iVar6;
          iVar1 = iVar19 + 2;
          *(int *)((longlong)param_1 + 0x7c) = iVar1;
          iVar19 = iVar19 + 3;
          *(int *)(param_1 + 7) = iVar19;
          FUN_140053550((longlong)plVar11,0x61,local_48,iVar19,2);
          FUN_140011c70(plVar11,local_48);
          iVar4 = FUN_140073be0((longlong)plVar11,0x12,iVar19);
          FUN_140053550((longlong)plVar11,0x62,local_48,2,
                        (uint)((*(byte *)(lVar2 + 0x30) & 2) == 0) * 3 + 1);
          FUN_140053550((longlong)plVar11,0x62,local_48,5,(uint)*(byte *)(lVar2 + 0x60));
          if (*(char *)(*plVar11 + 99) == '\0') {
            iVar14 = (int)plVar11[0x13] + -1;
            if (-1 < iVar4) {
              iVar14 = iVar4;
            }
            puVar15 = (undefined1 *)((longlong)iVar14 * 0x18 + plVar11[0x12]);
          }
          else {
            puVar15 = &DAT_14011eb68;
          }
          *(int *)(puVar15 + 8) = (int)plVar11[0x13];
          if (param_6 == 0 && param_5 == 0) {
            uVar7 = FUN_140053550((longlong)plVar11,0x91,local_48,iVar1,1);
            *(undefined4 *)(param_1 + 0x16) = uVar7;
          }
          else {
            FUN_1400534d0((longlong)plVar11,0x46,0,iVar1);
          }
          FUN_140080d60(param_1,local_48);
          FUN_1400534d0((longlong)plVar11,0x7d,0,iVar6);
          FUN_140073cc0(plVar11,0x4b,6,iVar19,0,(longlong *)&DAT_14010479d,0xffffffff);
          FUN_140053550((longlong)plVar11,0x7e,0,iVar19,iVar6);
          if (0 < (longlong)(int)plVar11[0x13]) {
            *(undefined2 *)(plVar11[0x12] + -0x16 + (longlong)(int)plVar11[0x13] * 0x18) = 8;
          }
          FUN_140073c50((longlong)plVar11,0x78);
          return;
        }
        *(undefined4 *)(param_1 + 3) = 7;
      }
      *(int *)(param_1 + 6) = (int)param_1[6] + 1;
    }
    else {
      uVar5 = (**(code **)(lVar13 + 0x1f8))
                        (*(undefined8 *)(lVar13 + 0x200),0x12,pcVar16,0,uVar9,param_1[0x2a]);
      if (uVar5 == 1) {
LAB_14005a5d8:
        uVar7 = 0x17;
      }
      else {
        if ((uVar5 & 0xfffffffd) == 0) {
          if (uVar5 == 0) goto LAB_14005a282;
          goto LAB_14005a631;
        }
LAB_14005a61a:
        uVar7 = 1;
      }
      FUN_1400117e0(param_1);
      *(undefined4 *)(param_1 + 3) = uVar7;
    }
LAB_14005a631:
    *(undefined1 *)((longlong)param_1 + 0x1d) = 1;
    lVar17 = *(longlong *)(lVar2 + 0x300);
  }
  else {
    *(undefined1 *)((longlong)param_1 + 0x1d) = 1;
    if (lVar2 == 0) goto LAB_14005a65e;
    lVar17 = *(longlong *)(lVar2 + 0x300);
  }
  if (lVar17 != 0) {
    FUN_14001cf80(lVar2,(ulonglong)pbVar8);
    return;
  }
  if (*(byte **)(lVar2 + 0x1f0) <= pbVar8) {
LAB_14005a65e:
    if (DAT_14011ca28 != 0) {
      iVar6 = (*DAT_14011ca60)(pbVar8);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar6;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
                    /* WARNING: Could not recover jumptable at 0x00014005a694. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    (*DAT_14011ca50)(pbVar8);
    return;
  }
  if (pbVar8 < *(byte **)(lVar2 + 0x1e0)) {
    if (pbVar8 < *(byte **)(lVar2 + 0x1e8)) goto LAB_14005a65e;
    *(undefined8 *)pbVar8 = *(undefined8 *)(lVar2 + 0x1c8);
    *(byte **)(lVar2 + 0x1c8) = pbVar8;
  }
  else {
    *(undefined8 *)pbVar8 = *(undefined8 *)(lVar2 + 0x1d8);
    *(byte **)(lVar2 + 0x1d8) = pbVar8;
  }
  return;
}

