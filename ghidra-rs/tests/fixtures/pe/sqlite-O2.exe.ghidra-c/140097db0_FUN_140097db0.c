
void FUN_140097db0(ulonglong *param_1,int param_2,undefined1 *param_3,int param_4)

{
  longlong *plVar1;
  longlong lVar2;
  undefined8 *puVar3;
  byte *pbVar4;
  bool bVar5;
  byte bVar6;
  int iVar7;
  longlong *plVar8;
  ulonglong uVar9;
  longlong lVar10;
  undefined1 *puVar11;
  undefined1 uVar12;
  int iVar13;
  uint uVar14;
  uint *puVar15;
  longlong lVar16;
  uint uVar17;
  int iVar18;
  longlong *plVar19;
  ulonglong *local_68;
  int local_44;
  
  plVar1 = (longlong *)param_1[2];
  *param_3 = 1;
  if (*(int *)(param_3 + 0x38) < 1) {
LAB_1400982ad:
    iVar13 = 0;
    if ((param_2 != 0) && (local_44 = param_2, *(int *)(param_3 + 0x2c) != 0)) goto LAB_1400982c1;
  }
  else {
    plVar19 = *(longlong **)(param_3 + 0x30);
    local_44 = 0;
    iVar13 = 0;
    do {
      lVar16 = *plVar19;
      puVar15 = *(uint **)(lVar16 + 0x20);
      if ((*(byte *)(lVar16 + 7) & 1) == 0) {
        uVar17 = 0;
        uVar14 = 0;
        if (puVar15 == (uint *)0x0) goto LAB_140098066;
LAB_140097e44:
        uVar17 = uVar14;
        uVar14 = *puVar15;
        if (uVar14 == 1) {
          if (*(char *)((longlong)param_1 + 0x1f) == '\0') {
            iVar18 = (int)param_1[7] + 1;
            *(int *)(param_1 + 7) = iVar18;
          }
          else {
            bVar6 = *(char *)((longlong)param_1 + 0x1f) - 1;
            *(byte *)((longlong)param_1 + 0x1f) = bVar6;
            iVar18 = *(int *)((longlong)param_1 + (ulonglong)bVar6 * 4 + 200);
          }
        }
        else if ((int)param_1[5] < (int)uVar14) {
          iVar18 = (int)param_1[7] + 1;
          *(uint *)(param_1 + 7) = (int)param_1[7] + uVar14;
        }
        else {
          iVar18 = *(int *)((longlong)param_1 + 0x2c);
          *(uint *)((longlong)param_1 + 0x2c) = iVar18 + uVar14;
          *(uint *)(param_1 + 5) = (int)param_1[5] - uVar14;
        }
        FUN_140078780(param_1,(ushort *)puVar15,iVar18,0,1);
        iVar7 = *(int *)((longlong)plVar19 + 0x14);
        if (-1 < iVar7) {
          if (uVar17 == 0) {
            uVar17 = *(int *)((longlong)param_1 + 0x44) - 1;
            *(uint *)((longlong)param_1 + 0x44) = uVar17;
          }
          iVar7 = FUN_1400aeb60(param_1,param_4,iVar7,uVar17,puVar15,iVar18);
          *(int *)((longlong)plVar19 + 0x14) = iVar7;
        }
        if ((*(byte *)(plVar19[1] + 4) & 0x20) != 0) {
          if ((int)uVar14 < 1) {
LAB_140098090:
            plVar8 = *(longlong **)(*param_1 + 0x10);
          }
          else {
            puVar15 = puVar15 + 2;
            iVar7 = 1;
            do {
              plVar8 = FUN_140055ee0(param_1,*(byte **)puVar15);
              if (plVar8 != (longlong *)0x0) break;
              puVar15 = puVar15 + 8;
              bVar5 = iVar7 < (int)uVar14;
              iVar7 = iVar7 + 1;
            } while (bVar5);
            if (plVar8 == (longlong *)0x0) goto LAB_140098090;
          }
          if (local_44 == 0) {
            if (*(int *)(param_3 + 0x2c) == 0) {
              local_44 = 0;
            }
            else {
              local_44 = (int)param_1[7] + 1;
              *(int *)(param_1 + 7) = local_44;
            }
          }
          FUN_140073cc0(plVar1,0x53,local_44,0,0,plVar8,0xfffffffe);
        }
      }
      else {
        pbVar4 = *(byte **)(*(longlong *)(lVar16 + 0x40) + 0x48);
        if (((*(int *)(param_3 + 0x2c) != 0) && (param_2 != 0)) &&
           ((*(uint *)(plVar19[1] + 4) & 0x20) != 0)) {
          if (local_44 == 0) {
            local_44 = (int)param_1[7] + 1;
            *(int *)(param_1 + 7) = local_44;
          }
          iVar18 = (int)plVar1[0x13];
          lVar16 = (longlong)iVar18;
          if (iVar18 < *(int *)((longlong)plVar1 + 0x9c)) {
            *(int *)(plVar1 + 0x13) = iVar18 + 1;
            lVar10 = plVar1[0x12];
            *(undefined4 *)(lVar10 + lVar16 * 0x18) = 0x4e;
            *(int *)(lVar10 + 4 + lVar16 * 0x18) = param_2;
            *(int *)(lVar10 + 8 + lVar16 * 0x18) = local_44;
            *(undefined4 *)(lVar10 + 0xc + lVar16 * 0x18) = 0;
            *(undefined8 *)(lVar10 + 0x10 + lVar16 * 0x18) = 0;
          }
          else {
            FUN_1400535b0((longlong)plVar1,0x4e,param_2,local_44,0);
          }
        }
        uVar17 = *(int *)((longlong)param_1 + 0x44) - 1;
        *(uint *)((longlong)param_1 + 0x44) = uVar17;
        FUN_14007a650(param_1,pbVar4,(ulonglong)uVar17,0x10);
        uVar14 = uVar17;
        if (puVar15 != (uint *)0x0) goto LAB_140097e44;
LAB_140098066:
        uVar14 = 0;
        iVar18 = 0;
        if ((*(byte *)(plVar19[1] + 4) & 0x20) != 0) goto LAB_140098090;
        iVar18 = 0;
      }
      local_68 = (ulonglong *)(plVar19 + 1);
      lVar16 = plVar19[2];
      iVar7 = (int)plVar1[0x13];
      lVar10 = (longlong)iVar7;
      if (iVar7 < *(int *)((longlong)plVar1 + 0x9c)) {
        *(int *)(plVar1 + 0x13) = iVar7 + 1;
        lVar2 = plVar1[0x12];
        *(undefined8 *)(lVar2 + lVar10 * 0x18) = 0xa0;
        *(int *)(lVar2 + 8 + lVar10 * 0x18) = iVar18;
        *(int *)(lVar2 + 0xc + lVar10 * 0x18) = (int)lVar16;
        *(undefined8 *)(lVar2 + 0x10 + lVar10 * 0x18) = 0;
      }
      else {
        FUN_1400535b0((longlong)plVar1,0xa0,0,iVar18,(int)lVar16);
      }
      puVar3 = (undefined8 *)*local_68;
      lVar16 = *plVar1;
      if (*(char *)(lVar16 + 99) == '\0') {
        lVar16 = plVar1[0x12];
        lVar10 = plVar1[0x13];
        *(undefined1 *)(lVar16 + -0x17 + (longlong)(int)lVar10 * 0x18) = 0xf8;
        *(undefined8 **)(lVar16 + -8 + (longlong)(int)lVar10 * 0x18) = puVar3;
      }
      else if ((*(byte *)((longlong)puVar3 + 4) & 0x10) != 0) {
        if (*(longlong *)(lVar16 + 0x300) == 0) {
          if (puVar3 < *(undefined8 **)(lVar16 + 0x1f0)) {
            if (puVar3 < *(undefined8 **)(lVar16 + 0x1e0)) {
              if (puVar3 < *(undefined8 **)(lVar16 + 0x1e8)) goto LAB_14009823a;
              *puVar3 = *(undefined8 *)(lVar16 + 0x1c8);
              *(undefined8 **)(lVar16 + 0x1c8) = puVar3;
            }
            else {
              *puVar3 = *(undefined8 *)(lVar16 + 0x1d8);
              *(undefined8 **)(lVar16 + 0x1d8) = puVar3;
            }
          }
          else {
LAB_14009823a:
            if (DAT_14011ca28 != 0) {
              iVar7 = (*DAT_14011ca60)(puVar3);
              DAT_14011e7a0 = DAT_14011e7a0 - iVar7;
              DAT_14011e7e8 = DAT_14011e7e8 + -1;
            }
            (*DAT_14011ca50)(puVar3);
          }
        }
        else {
          FUN_14001cf80(lVar16,(ulonglong)puVar3);
        }
      }
      if (0 < (longlong)(int)plVar1[0x13]) {
        *(ushort *)(plVar1[0x12] + -0x16 + (longlong)(int)plVar1[0x13] * 0x18) =
             (ushort)uVar14 & 0xff;
      }
      if (uVar14 == 1) {
        if (iVar18 != 0) {
          bVar6 = *(byte *)((longlong)param_1 + 0x1f);
          if ((ulonglong)bVar6 < 8) {
            *(byte *)((longlong)param_1 + 0x1f) = bVar6 + 1;
            *(int *)((longlong)param_1 + (ulonglong)bVar6 * 4 + 200) = iVar18;
          }
        }
      }
      else if ((int)param_1[5] < (int)uVar14) {
        *(uint *)(param_1 + 5) = uVar14;
        *(int *)((longlong)param_1 + 0x2c) = iVar18;
      }
      if (uVar17 != 0) {
        plVar8 = (longlong *)plVar1[3];
        if (*(int *)((longlong)plVar8 + 0x44) + (int)plVar8[9] < 0) {
          FUN_14007fcb0(plVar8,(longlong)plVar1,~uVar17);
        }
        else {
          *(int *)(plVar8[10] + (longlong)(int)~uVar17 * 4) = (int)plVar1[0x13];
        }
      }
      iVar13 = iVar13 + 1;
      plVar19 = plVar19 + 4;
    } while (iVar13 < *(int *)(param_3 + 0x38));
    if (local_44 == 0) goto LAB_1400982ad;
LAB_1400982c1:
    iVar13 = (int)plVar1[0x13];
    if (*(int *)((longlong)plVar1 + 0x9c) <= iVar13) {
      iVar13 = FUN_1400535b0((longlong)plVar1,0x12,local_44,0,0);
      iVar18 = *(int *)(param_3 + 0x2c);
      goto joined_r0x000140098302;
    }
    lVar10 = (longlong)iVar13;
    *(int *)(plVar1 + 0x13) = iVar13 + 1;
    lVar16 = plVar1[0x12];
    *(undefined4 *)(lVar16 + lVar10 * 0x18) = 0x12;
    *(int *)(lVar16 + 4 + lVar10 * 0x18) = local_44;
    puVar3 = (undefined8 *)(lVar16 + 8 + lVar10 * 0x18);
    *puVar3 = 0;
    puVar3[1] = 0;
  }
  iVar18 = *(int *)(param_3 + 0x2c);
joined_r0x000140098302:
  if (0 < iVar18) {
    puVar15 = (uint *)(*(longlong *)(param_3 + 0x20) + 0x14);
    iVar18 = 0;
    do {
      if (param_1[2] != 0) {
        pbVar4 = *(byte **)(puVar15 + -3);
        uVar14 = *puVar15;
        uVar9 = FUN_140074a40(param_1,pbVar4,(ulonglong)uVar14);
        uVar17 = (uint)uVar9;
        if (uVar17 != uVar14) {
          if ((pbVar4 == (byte *)0x0) || (uVar12 = 0x4e, (pbVar4[6] & 0x20) == 0)) {
            uVar12 = 0x4f;
          }
          uVar9 = param_1[2];
          iVar7 = *(int *)(uVar9 + 0x98);
          lVar16 = (longlong)iVar7;
          if (iVar7 < *(int *)(uVar9 + 0x9c)) {
            *(int *)(uVar9 + 0x98) = iVar7 + 1;
            lVar10 = *(longlong *)(uVar9 + 0x90);
            *(undefined1 *)(lVar10 + lVar16 * 0x18) = uVar12;
            *(undefined2 *)(lVar10 + 2 + lVar16 * 0x18) = 0;
            *(uint *)(lVar10 + 4 + lVar16 * 0x18) = uVar17;
            *(uint *)(lVar10 + 8 + lVar16 * 0x18) = uVar14;
            *(undefined4 *)(lVar10 + 0xc + lVar16 * 0x18) = 0;
            *(undefined8 *)(lVar10 + 0x10 + lVar16 * 0x18) = 0;
            *(undefined1 *)(lVar10 + 1 + lVar16 * 0x18) = 0;
          }
          else {
            FUN_1400535b0(uVar9,uVar12,uVar17,uVar14,0);
          }
        }
      }
      iVar18 = iVar18 + 1;
      puVar15 = puVar15 + 8;
    } while (iVar18 < *(int *)(param_3 + 0x2c));
  }
  *param_3 = 0;
  if (iVar13 != 0) {
    iVar18 = (int)plVar1[0x13] + -1;
    if (iVar13 == iVar18) {
      *(int *)(plVar1 + 0x13) = iVar13;
    }
    else {
      if (*(char *)(*plVar1 + 99) == '\0') {
        if (-1 < iVar13) {
          iVar18 = iVar13;
        }
        puVar11 = (undefined1 *)((longlong)iVar18 * 0x18 + plVar1[0x12]);
      }
      else {
        puVar11 = &DAT_14011eb68;
      }
      *(int *)(puVar11 + 8) = (int)plVar1[0x13];
    }
  }
  return;
}

