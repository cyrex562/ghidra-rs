
void FUN_1400c2ab0(ulonglong *param_1,undefined8 *param_2,undefined8 *param_3,undefined4 param_4,
                  int param_5,int param_6)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  undefined8 *puVar5;
  byte bVar6;
  byte bVar7;
  ushort uVar8;
  ulonglong uVar9;
  byte *pbVar10;
  ulonglong uVar11;
  bool bVar12;
  int iVar13;
  int iVar14;
  int iVar15;
  int iVar16;
  int iVar17;
  int iVar18;
  uint uVar19;
  longlong *plVar20;
  ulonglong uVar21;
  longlong lVar22;
  int *piVar23;
  undefined8 *puVar24;
  longlong *plVar25;
  int iVar26;
  int iVar27;
  longlong lVar28;
  undefined1 *puVar29;
  uint uVar30;
  undefined4 uVar31;
  int iVar32;
  ulonglong uVar33;
  int iVar34;
  undefined8 *puVar35;
  uint uVar36;
  int local_c0;
  int local_64;
  
  uVar9 = *param_1;
  plVar20 = (longlong *)param_1[2];
  iVar18 = param_5 + 9;
  iVar34 = (int)param_1[7];
  if ((int)param_1[7] <= iVar18) {
    iVar34 = iVar18;
  }
  *(int *)(param_1 + 7) = iVar34;
  if (plVar20 == (longlong *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(uVar9 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((longlong)param_1 + 0x23) = 1;
    }
    plVar20 = FUN_1400119b0((longlong *)param_1);
  }
  if (param_2 == (undefined8 *)0x0) {
    return;
  }
  if (plVar20 == (longlong *)0x0) {
    return;
  }
  if (*(char *)((longlong)param_2 + 0x3f) != '\0') {
    return;
  }
  pbVar10 = (byte *)*param_2;
  uVar21 = FUN_140012aa0((byte *)"sqlite\\_%",pbVar10,&DAT_1400fd54d,0x5c);
  if ((int)uVar21 == 0) {
    return;
  }
  if (param_2[0xc] == 0) {
    iVar34 = -0x8000;
  }
  else {
    plVar25 = (longlong *)(*(longlong *)(uVar9 + 0x20) + 0x18);
    iVar34 = -1;
    do {
      iVar34 = iVar34 + 1;
      lVar22 = *plVar25;
      plVar25 = plVar25 + 4;
    } while (lVar22 != param_2[0xc]);
  }
  uVar21 = *param_1;
  if (((*(code **)(uVar21 + 0x1f8) == (code *)0x0) || (*(char *)(uVar21 + 0xc5) != '\0')) ||
     (*(char *)((longlong)param_1 + 0x10c) != '\0')) {
joined_r0x0001400c2bdc:
    if ((iVar34 != 1) &&
       (*(char *)(*(longlong *)(*(longlong *)(*param_1 + 0x20) + 8 + (longlong)iVar34 * 0x20) + 0x11
                 ) != '\0')) {
      FUN_1400745f0((longlong *)param_1,iVar34,*(int *)(param_2 + 5),'\0',pbVar10);
    }
    iVar27 = param_5 + 6;
    iVar13 = param_6 + 2;
    if (param_6 + 2 < *(int *)((longlong)param_1 + 0x34)) {
      iVar13 = *(int *)((longlong)param_1 + 0x34);
    }
    *(int *)((longlong)param_1 + 0x34) = iVar13;
    FUN_1400741f0(param_1,param_6,iVar34,param_2,100);
    plVar25 = (longlong *)*param_2;
    iVar13 = (int)plVar20[0x13];
    if (iVar13 < *(int *)((longlong)plVar20 + 0x9c)) {
      lVar28 = (longlong)iVar13;
      *(int *)(plVar20 + 0x13) = iVar13 + 1;
      lVar22 = plVar20[0x12];
      *(undefined8 *)(lVar22 + lVar28 * 0x18) = 0x74;
      *(int *)(lVar22 + 8 + lVar28 * 0x18) = iVar27;
      *(undefined4 *)(lVar22 + 0xc + lVar28 * 0x18) = 0;
      *(undefined8 *)(lVar22 + 0x10 + lVar28 * 0x18) = 0;
    }
    else {
      iVar13 = FUN_1400535b0((longlong)plVar20,0x74,0,iVar27,0);
    }
    if (*(char *)(*plVar20 + 99) == '\0') {
      if (iVar13 < 0) {
        iVar13 = (int)plVar20[0x13] + -1;
      }
      FUN_1400537b0(plVar20,(longlong)iVar13 * 0x18 + plVar20[0x12],plVar25,0);
    }
    iVar13 = param_5 + 4;
    iVar1 = param_5 + 7;
    iVar2 = param_5 + 8;
    puVar35 = (undefined8 *)param_2[2];
    if (puVar35 == (undefined8 *)0x0) {
      bVar12 = true;
    }
    else {
      iVar3 = param_5 + 1;
      iVar4 = param_5 + 2;
      iVar14 = param_6 + 1;
      bVar12 = true;
      do {
        if ((param_3 == (undefined8 *)0x0) || (param_3 == puVar35)) {
          if (puVar35[9] == 0) {
            bVar12 = false;
          }
          if (((*(byte *)(param_2 + 6) & 0x80) == 0) ||
             ((*(uint *)((longlong)puVar35 + 100) & 3) != 2)) {
            uVar36 = (uint)*(ushort *)(puVar35 + 0xc);
            uVar19 = (uint)*(ushort *)(puVar35 + 0xc);
            plVar25 = (longlong *)*puVar35;
            if ((*(uint *)((longlong)puVar35 + 100) & 8) != 0) {
              uVar19 = (uint)*(ushort *)((longlong)puVar35 + 0x5e);
            }
          }
          else {
            uVar36 = (uint)*(ushort *)((longlong)puVar35 + 0x5e);
            uVar19 = (uint)*(ushort *)((longlong)puVar35 + 0x5e);
            plVar25 = (longlong *)*param_2;
          }
          iVar15 = (int)plVar20[0x13];
          if (iVar15 < *(int *)((longlong)plVar20 + 0x9c)) {
            lVar28 = (longlong)iVar15;
            *(int *)(plVar20 + 0x13) = iVar15 + 1;
            lVar22 = plVar20[0x12];
            *(undefined8 *)(lVar22 + lVar28 * 0x18) = 0x74;
            *(int *)(lVar22 + 8 + lVar28 * 0x18) = iVar1;
            *(undefined4 *)(lVar22 + 0xc + lVar28 * 0x18) = 0;
            *(undefined8 *)(lVar22 + 0x10 + lVar28 * 0x18) = 0;
          }
          else {
            iVar15 = FUN_1400535b0((longlong)plVar20,0x74,0,iVar1,0);
          }
          if (*(char *)(*plVar20 + 99) == '\0') {
            if (iVar15 < 0) {
              iVar15 = (int)plVar20[0x13] + -1;
            }
            FUN_1400537b0(plVar20,(longlong)iVar15 * 0x18 + plVar20[0x12],plVar25,0);
          }
          uVar30 = uVar19 - 1;
          uVar21 = (ulonglong)uVar30;
          iVar15 = iVar18 + uVar30;
          if ((int)(iVar18 + uVar30) < (int)param_1[7]) {
            iVar15 = (int)param_1[7];
          }
          *(int *)(param_1 + 7) = iVar15;
          uVar31 = *(undefined4 *)(puVar35 + 0xb);
          iVar15 = (int)plVar20[0x13];
          lVar22 = (longlong)iVar15;
          if (iVar15 < *(int *)((longlong)plVar20 + 0x9c)) {
            *(int *)(plVar20 + 0x13) = iVar15 + 1;
            lVar28 = plVar20[0x12];
            *(undefined4 *)(lVar28 + lVar22 * 0x18) = 100;
            *(int *)(lVar28 + 4 + lVar22 * 0x18) = iVar14;
            *(undefined4 *)(lVar28 + 8 + lVar22 * 0x18) = uVar31;
            *(int *)(lVar28 + 0xc + lVar22 * 0x18) = iVar34;
            *(undefined8 *)(lVar28 + 0x10 + lVar22 * 0x18) = 0;
          }
          else {
            FUN_1400535b0((longlong)plVar20,100,iVar14,uVar31,iVar34);
          }
          plVar25 = (longlong *)param_1[2];
          piVar23 = FUN_140074710(param_1,(longlong)puVar35);
          if (piVar23 != (int *)0x0) {
            if (*(char *)(*plVar25 + 99) == '\0') {
              lVar22 = plVar25[0x12];
              lVar28 = plVar25[0x13];
              *(undefined1 *)(lVar22 + -0x17 + (longlong)(int)lVar28 * 0x18) = 0xf7;
              *(int **)(lVar22 + -8 + (longlong)(int)lVar28 * 0x18) = piVar23;
            }
            else if ((*(longlong *)(*plVar25 + 0x300) == 0) &&
                    (*piVar23 = *piVar23 + -1, *piVar23 == 0)) {
              lVar22 = *(longlong *)(piVar23 + 4);
              if (lVar22 == 0) {
LAB_1400c3c9f:
                if (DAT_14011ca28 != 0) {
                  iVar15 = (*DAT_14011ca60)(piVar23);
                  DAT_14011e7a0 = DAT_14011e7a0 - iVar15;
                  DAT_14011e7e8 = DAT_14011e7e8 + -1;
                }
                (*DAT_14011ca50)(piVar23);
              }
              else if (*(longlong *)(lVar22 + 0x300) == 0) {
                if (*(int **)(lVar22 + 0x1f0) <= piVar23) goto LAB_1400c3c9f;
                if (piVar23 < *(int **)(lVar22 + 0x1e0)) {
                  if (piVar23 < *(int **)(lVar22 + 0x1e8)) goto LAB_1400c3c9f;
                  *(undefined8 *)piVar23 = *(undefined8 *)(lVar22 + 0x1c8);
                  *(int **)(lVar22 + 0x1c8) = piVar23;
                }
                else {
                  *(undefined8 *)piVar23 = *(undefined8 *)(lVar22 + 0x1d8);
                  *(int **)(lVar22 + 0x1d8) = piVar23;
                }
              }
              else {
                FUN_14001cf80(lVar22,(ulonglong)piVar23);
              }
            }
          }
          iVar15 = (int)plVar20[0x13];
          lVar22 = (longlong)iVar15;
          if (iVar15 < *(int *)((longlong)plVar20 + 0x9c)) {
            *(int *)(plVar20 + 0x13) = iVar15 + 1;
            lVar28 = plVar20[0x12];
            *(undefined4 *)(lVar28 + lVar22 * 0x18) = 0x46;
            *(uint *)(lVar28 + 4 + lVar22 * 0x18) = uVar36;
            *(int *)(lVar28 + 8 + lVar22 * 0x18) = iVar4;
            *(undefined4 *)(lVar28 + 0xc + lVar22 * 0x18) = 0;
            *(undefined8 *)(lVar28 + 0x10 + lVar22 * 0x18) = 0;
          }
          else {
            FUN_1400535b0((longlong)plVar20,0x46,uVar36,iVar4,0);
          }
          uVar8 = *(ushort *)((longlong)puVar35 + 0x5e);
          iVar15 = (int)plVar20[0x13];
          lVar22 = (longlong)iVar15;
          if (iVar15 < *(int *)((longlong)plVar20 + 0x9c)) {
            *(int *)(plVar20 + 0x13) = iVar15 + 1;
            lVar28 = plVar20[0x12];
            *(undefined4 *)(lVar28 + lVar22 * 0x18) = 0x46;
            *(uint *)(lVar28 + 4 + lVar22 * 0x18) = (uint)uVar8;
            *(int *)(lVar28 + 8 + lVar22 * 0x18) = param_5 + 3;
            *(undefined4 *)(lVar28 + 0xc + lVar22 * 0x18) = 0;
            *(undefined8 *)(lVar28 + 0x10 + lVar22 * 0x18) = 0;
          }
          else {
            FUN_1400535b0((longlong)plVar20,0x46,(uint)uVar8,param_5 + 3,0);
          }
          local_c0 = (int)plVar20[0x13];
          if (local_c0 < *(int *)((longlong)plVar20 + 0x9c)) {
            lVar28 = (longlong)local_c0;
            *(int *)(plVar20 + 0x13) = local_c0 + 1;
            lVar22 = plVar20[0x12];
            *(undefined4 *)(lVar22 + lVar28 * 0x18) = 0x26;
            *(int *)(lVar22 + 4 + lVar28 * 0x18) = iVar14;
            puVar24 = (undefined8 *)(lVar22 + 8 + lVar28 * 0x18);
            *puVar24 = 0;
            puVar24[1] = 0;
          }
          else {
            local_c0 = FUN_1400535b0((longlong)plVar20,0x26,iVar14,0,0);
          }
          iVar15 = (int)plVar20[0x13];
          lVar22 = (longlong)iVar15;
          if (iVar15 < *(int *)((longlong)plVar20 + 0x9c)) {
            *(int *)(plVar20 + 0x13) = iVar15 + 1;
            lVar28 = plVar20[0x12];
            *(undefined4 *)(lVar28 + lVar22 * 0x18) = 0x60;
            *(int *)(lVar28 + 4 + lVar22 * 0x18) = iVar14;
            *(int *)(lVar28 + 8 + lVar22 * 0x18) = iVar13;
            *(undefined4 *)(lVar28 + 0xc + lVar22 * 0x18) = 1;
            *(undefined8 *)(lVar28 + 0x10 + lVar22 * 0x18) = 0;
          }
          else {
            FUN_1400535b0((longlong)plVar20,0x60,iVar14,iVar13,1);
          }
          uVar31 = *(undefined4 *)(uVar9 + 0x2e0);
          iVar15 = (int)plVar20[0x13];
          lVar22 = (longlong)iVar15;
          if (iVar15 < *(int *)((longlong)plVar20 + 0x9c)) {
            *(int *)(plVar20 + 0x13) = iVar15 + 1;
            lVar28 = plVar20[0x12];
            *(undefined4 *)(lVar28 + lVar22 * 0x18) = 0x46;
            *(undefined4 *)(lVar28 + 4 + lVar22 * 0x18) = uVar31;
            *(int *)(lVar28 + 8 + lVar22 * 0x18) = param_5 + 5;
            *(undefined4 *)(lVar28 + 0xc + lVar22 * 0x18) = 0;
            *(undefined8 *)(lVar28 + 0x10 + lVar22 * 0x18) = 0;
          }
          else {
            FUN_1400535b0((longlong)plVar20,0x46,uVar31,param_5 + 5,0);
          }
          FUN_140078bf0((longlong *)param_1,0,iVar4,iVar3,4,(undefined8 *)&DAT_140106d90,0);
          iVar15 = (int)plVar20[0x13];
          lVar22 = (longlong)iVar15;
          if (iVar15 < *(int *)((longlong)plVar20 + 0x9c)) {
            *(int *)(plVar20 + 0x13) = iVar15 + 1;
            lVar28 = plVar20[0x12];
            *(undefined8 *)(lVar28 + lVar22 * 0x18) = 0x46;
            *(int *)(lVar28 + 8 + lVar22 * 0x18) = iVar4;
            *(undefined4 *)(lVar28 + 0xc + lVar22 * 0x18) = 0;
            *(undefined8 *)(lVar28 + 0x10 + lVar22 * 0x18) = 0;
            if (1 < uVar19) goto LAB_1400c3240;
LAB_1400c320c:
            local_64 = (int)plVar20[0x13];
          }
          else {
            FUN_1400535b0((longlong)plVar20,0x46,0,iVar4,0);
            if (uVar19 < 2) goto LAB_1400c320c;
LAB_1400c3240:
            iVar15 = *(int *)((longlong)param_1 + 0x44);
            iVar16 = iVar15 + -1;
            *(int *)((longlong)param_1 + 0x44) = iVar16;
            puVar24 = FUN_14001cfd0(uVar9,uVar21 * 4);
            if (puVar24 == (undefined8 *)0x0) goto LAB_1400c2d47;
            iVar17 = (int)plVar20[0x13];
            lVar22 = (longlong)iVar17;
            if (iVar17 < *(int *)((longlong)plVar20 + 0x9c)) {
              *(int *)(plVar20 + 0x13) = iVar17 + 1;
              lVar28 = plVar20[0x12];
              *(undefined1 *)(lVar28 + lVar22 * 0x18) = 0xb;
              puVar5 = (undefined8 *)(lVar28 + 1 + lVar22 * 0x18);
              *puVar5 = 0;
              puVar5[1] = 0;
              *(undefined8 *)(lVar28 + 0x10 + lVar22 * 0x18) = 0;
            }
            else {
              FUN_1400535b0((longlong)plVar20,0xb,0,0,0);
            }
            local_64 = (int)plVar20[0x13];
            if (((uVar30 == 1) && (*(short *)((longlong)puVar35 + 0x5e) == 1)) &&
               (*(char *)((longlong)puVar35 + 0x62) != '\0')) {
              if (local_64 < *(int *)((longlong)plVar20 + 0x9c)) {
                lVar28 = (longlong)local_64;
                *(int *)(plVar20 + 0x13) = local_64 + 1;
                lVar22 = plVar20[0x12];
                *(undefined4 *)(lVar22 + lVar28 * 0x18) = 0x33;
                *(int *)(lVar22 + 4 + lVar28 * 0x18) = iVar18;
                *(int *)(lVar22 + 8 + lVar28 * 0x18) = iVar16;
                *(undefined4 *)(lVar22 + 0xc + lVar28 * 0x18) = 0;
                *(undefined8 *)(lVar22 + 0x10 + lVar28 * 0x18) = 0;
              }
              else {
                FUN_1400535b0((longlong)plVar20,0x33,iVar18,iVar16,0);
              }
            }
            uVar33 = 0;
            do {
              pbVar10 = *(byte **)(puVar35[8] + uVar33 * 8);
              uVar11 = *param_1;
              bVar6 = *(byte *)(uVar11 + 0x60);
              bVar7 = *(byte *)(uVar11 + 0xc5);
              plVar25 = (longlong *)FUN_14004dff0(uVar11,(ulonglong)bVar6,pbVar10,(uint)bVar7);
              if ((bVar7 == 0) && ((plVar25 == (longlong *)0x0 || (plVar25[3] == 0)))) {
                plVar25 = FUN_1400561a0(param_1,(ulonglong)bVar6,plVar25,pbVar10);
              }
              iVar17 = (int)plVar20[0x13];
              lVar22 = (longlong)iVar17;
              iVar32 = (int)uVar33;
              if (iVar17 < *(int *)((longlong)plVar20 + 0x9c)) {
                *(int *)(plVar20 + 0x13) = iVar17 + 1;
                lVar28 = plVar20[0x12];
                *(undefined4 *)(lVar28 + lVar22 * 0x18) = 0x46;
                *(int *)(lVar28 + 4 + lVar22 * 0x18) = iVar32;
                *(int *)(lVar28 + 8 + lVar22 * 0x18) = iVar4;
                *(undefined4 *)(lVar28 + 0xc + lVar22 * 0x18) = 0;
                *(undefined8 *)(lVar28 + 0x10 + lVar22 * 0x18) = 0;
              }
              else {
                FUN_1400535b0((longlong)plVar20,0x46,iVar32,iVar4,0);
              }
              iVar17 = (int)plVar20[0x13];
              lVar22 = (longlong)iVar17;
              if (iVar17 < *(int *)((longlong)plVar20 + 0x9c)) {
                *(int *)(plVar20 + 0x13) = iVar17 + 1;
                lVar28 = plVar20[0x12];
                *(undefined4 *)(lVar28 + lVar22 * 0x18) = 0x5c;
                *(int *)(lVar28 + 4 + lVar22 * 0x18) = iVar14;
                *(int *)(lVar28 + 8 + lVar22 * 0x18) = iVar32;
                *(int *)(lVar28 + 0xc + lVar22 * 0x18) = iVar13;
                *(undefined8 *)(lVar28 + 0x10 + lVar22 * 0x18) = 0;
              }
              else {
                FUN_1400535b0((longlong)plVar20,0x5c,iVar14,iVar32,iVar13);
              }
              iVar17 = FUN_140073cc0(plVar20,0x34,iVar13,0,iVar18 + iVar32,plVar25,0xfffffffe);
              *(int *)((longlong)puVar24 + uVar33 * 4) = iVar17;
              iVar17 = (int)plVar20[0x13];
              lVar22 = (longlong)iVar17;
              if (0 < lVar22) {
                *(undefined2 *)(plVar20[0x12] + -0x16 + lVar22 * 0x18) = 0x80;
              }
              uVar33 = uVar33 + 1;
            } while (uVar21 != uVar33);
            if (iVar17 < *(int *)((longlong)plVar20 + 0x9c)) {
              *(int *)(plVar20 + 0x13) = iVar17 + 1;
              lVar28 = plVar20[0x12];
              *(undefined4 *)(lVar28 + lVar22 * 0x18) = 0x46;
              *(uint *)(lVar28 + 4 + lVar22 * 0x18) = uVar30;
              *(int *)(lVar28 + 8 + lVar22 * 0x18) = iVar4;
              *(undefined4 *)(lVar28 + 0xc + lVar22 * 0x18) = 0;
              *(undefined8 *)(lVar28 + 0x10 + lVar22 * 0x18) = 0;
            }
            else {
              FUN_1400535b0((longlong)plVar20,0x46,uVar30,iVar4,0);
            }
            iVar17 = (int)plVar20[0x13];
            lVar22 = (longlong)iVar17;
            if (iVar17 < *(int *)((longlong)plVar20 + 0x9c)) {
              *(int *)(plVar20 + 0x13) = iVar17 + 1;
              lVar28 = plVar20[0x12];
              *(undefined8 *)(lVar28 + lVar22 * 0x18) = 0xb;
              *(int *)(lVar28 + 8 + lVar22 * 0x18) = iVar16;
              *(undefined4 *)(lVar28 + 0xc + lVar22 * 0x18) = 0;
              *(undefined8 *)(lVar28 + 0x10 + lVar22 * 0x18) = 0;
            }
            else {
              FUN_1400535b0((longlong)plVar20,0xb,0,iVar16,0);
            }
            puVar29 = &DAT_14011eb68;
            if (*(char *)(*plVar20 + 99) == '\0') {
              iVar16 = local_64;
              if (local_64 < 1) {
                iVar16 = (int)plVar20[0x13];
              }
              puVar29 = (undefined1 *)(plVar20[0x12] + (longlong)iVar16 * 0x18 + -0x18);
            }
            *(int *)(puVar29 + 8) = (int)plVar20[0x13];
            if ((int)uVar30 < 2) {
              uVar21 = 1;
            }
            uVar33 = 0;
            do {
              iVar16 = (int)plVar20[0x13];
              puVar29 = &DAT_14011eb68;
              if (*(char *)(*plVar20 + 99) == '\0') {
                iVar17 = *(int *)((longlong)puVar24 + uVar33 * 4);
                iVar32 = iVar16 + -1;
                if (-1 < iVar17) {
                  iVar32 = iVar17;
                }
                puVar29 = (undefined1 *)((longlong)iVar32 * 0x18 + plVar20[0x12]);
              }
              *(int *)(puVar29 + 8) = iVar16;
              iVar17 = (int)uVar33;
              if (iVar16 < *(int *)((longlong)plVar20 + 0x9c)) {
                lVar28 = (longlong)iVar16;
                *(int *)(plVar20 + 0x13) = iVar16 + 1;
                lVar22 = plVar20[0x12];
                *(undefined4 *)(lVar22 + lVar28 * 0x18) = 0x5c;
                *(int *)(lVar22 + 4 + lVar28 * 0x18) = iVar14;
                *(int *)(lVar22 + 8 + lVar28 * 0x18) = iVar17;
                *(int *)(lVar22 + 0xc + lVar28 * 0x18) = iVar18 + iVar17;
                *(undefined8 *)(lVar22 + 0x10 + lVar28 * 0x18) = 0;
              }
              else {
                FUN_1400535b0((longlong)plVar20,0x5c,iVar14,iVar17,iVar18 + iVar17);
              }
              uVar33 = uVar33 + 1;
            } while (uVar21 != uVar33);
            plVar25 = (longlong *)plVar20[3];
            iVar15 = -iVar15;
            if (*(int *)((longlong)plVar25 + 0x44) + (int)plVar25[9] < 0) {
              FUN_14007fcb0(plVar25,(longlong)plVar20,iVar15);
            }
            else {
              *(int *)(plVar25[10] + (longlong)iVar15 * 4) = (int)plVar20[0x13];
            }
            if (*(longlong *)(uVar9 + 0x300) == 0) {
              if (puVar24 < *(undefined8 **)(uVar9 + 0x1f0)) {
                if (puVar24 < *(undefined8 **)(uVar9 + 0x1e0)) {
                  if (puVar24 < *(undefined8 **)(uVar9 + 0x1e8)) goto LAB_1400c3742;
                  *puVar24 = *(undefined8 *)(uVar9 + 0x1c8);
                  *(undefined8 **)(uVar9 + 0x1c8) = puVar24;
                }
                else {
                  *puVar24 = *(undefined8 *)(uVar9 + 0x1d8);
                  *(undefined8 **)(uVar9 + 0x1d8) = puVar24;
                }
              }
              else {
LAB_1400c3742:
                if (DAT_14011ca28 != 0) {
                  iVar15 = (*DAT_14011ca60)(puVar24);
                  DAT_14011e7a0 = DAT_14011e7a0 - iVar15;
                  DAT_14011e7e8 = DAT_14011e7e8 + -1;
                }
                (*DAT_14011ca50)(puVar24);
              }
            }
            else {
              FUN_14001cf80(uVar9,(ulonglong)puVar24);
            }
          }
          FUN_140078bf0((longlong *)param_1,1,iVar3,iVar13,2,(undefined8 *)&DAT_140106de8,0);
          iVar15 = (int)plVar20[0x13];
          lVar22 = (longlong)iVar15;
          if (*(int *)(uVar9 + 0x2e0) == 0) {
            if (iVar15 < *(int *)((longlong)plVar20 + 0x9c)) {
              *(int *)(plVar20 + 0x13) = iVar15 + 1;
              lVar28 = plVar20[0x12];
              *(undefined4 *)(lVar28 + lVar22 * 0x18) = 5;
              *(int *)(lVar28 + 4 + lVar22 * 0x18) = iVar14;
              *(int *)(lVar28 + 8 + lVar22 * 0x18) = local_64;
              *(undefined4 *)(lVar28 + 0xc + lVar22 * 0x18) = 0;
              *(undefined8 *)(lVar28 + 0x10 + lVar22 * 0x18) = 0;
            }
            else {
              FUN_1400535b0((longlong)plVar20,5,iVar14,local_64,0);
            }
          }
          else {
            if (iVar15 < *(int *)((longlong)plVar20 + 0x9c)) {
              *(int *)(plVar20 + 0x13) = iVar15 + 1;
              lVar28 = plVar20[0x12];
              *(undefined4 *)(lVar28 + lVar22 * 0x18) = 0x32;
              *(int *)(lVar28 + 4 + lVar22 * 0x18) = iVar13;
              puVar24 = (undefined8 *)(lVar28 + 8 + lVar22 * 0x18);
              *puVar24 = 0;
              puVar24[1] = 0;
            }
            else {
              iVar15 = FUN_1400535b0((longlong)plVar20,0x32,iVar13,0,0);
            }
            iVar16 = (int)plVar20[0x13];
            if (iVar16 < *(int *)((longlong)plVar20 + 0x9c)) {
              lVar28 = (longlong)iVar16;
              *(int *)(plVar20 + 0x13) = iVar16 + 1;
              lVar22 = plVar20[0x12];
              *(undefined4 *)(lVar22 + lVar28 * 0x18) = 0x12;
              *(int *)(lVar22 + 4 + lVar28 * 0x18) = iVar13;
              puVar24 = (undefined8 *)(lVar22 + 8 + lVar28 * 0x18);
              *puVar24 = 0;
              puVar24[1] = 0;
            }
            else {
              iVar16 = FUN_1400535b0((longlong)plVar20,0x12,iVar13,0,0);
            }
            iVar17 = (int)plVar20[0x13];
            if (iVar17 < *(int *)((longlong)plVar20 + 0x9c)) {
              lVar28 = (longlong)iVar17;
              *(int *)(plVar20 + 0x13) = iVar17 + 1;
              lVar22 = plVar20[0x12];
              *(undefined4 *)(lVar22 + lVar28 * 0x18) = 0x1a;
              *(int *)(lVar22 + 4 + lVar28 * 0x18) = iVar14;
              *(undefined4 *)(lVar22 + 8 + lVar28 * 0x18) = 0;
              *(int *)(lVar22 + 0xc + lVar28 * 0x18) = iVar18;
              *(undefined8 *)(lVar22 + 0x10 + lVar28 * 0x18) = 0;
            }
            else {
              iVar17 = FUN_1400535b0((longlong)plVar20,0x1a,iVar14,0,iVar18);
            }
            if (*(char *)(*plVar20 + 99) == '\0') {
              lVar22 = plVar20[0x12];
              *(undefined1 *)(lVar22 + 1 + (longlong)iVar17 * 0x18) = 0xfd;
              *(undefined4 *)(lVar22 + 0x10 + (longlong)iVar17 * 0x18) = 1;
              iVar32 = (int)plVar20[0x13];
              if (*(char *)(*plVar20 + 99) == '\0') {
                iVar26 = iVar32 + -1;
                if (-1 < iVar15) {
                  iVar26 = iVar15;
                }
                puVar29 = (undefined1 *)((longlong)iVar26 * 0x18 + plVar20[0x12]);
              }
              else {
                puVar29 = &DAT_14011eb68;
              }
            }
            else {
              iVar32 = (int)plVar20[0x13];
              puVar29 = &DAT_14011eb68;
            }
            *(int *)(puVar29 + 8) = iVar32;
            if (iVar32 < *(int *)((longlong)plVar20 + 0x9c)) {
              *(int *)(plVar20 + 0x13) = iVar32 + 1;
              lVar22 = plVar20[0x12];
              lVar28 = (longlong)iVar32;
              *(undefined4 *)(lVar22 + lVar28 * 0x18) = 5;
              *(int *)(lVar22 + 4 + lVar28 * 0x18) = iVar14;
              *(int *)(lVar22 + 8 + lVar28 * 0x18) = local_64;
              *(undefined4 *)(lVar22 + 0xc + lVar28 * 0x18) = 0;
              *(undefined8 *)(lVar22 + 0x10 + lVar28 * 0x18) = 0;
            }
            else {
              FUN_1400535b0((longlong)plVar20,5,iVar14,local_64,0);
            }
            iVar15 = (int)plVar20[0x13];
            if (*(char *)(*plVar20 + 99) == '\0') {
              if (iVar16 < 0) {
                iVar16 = iVar15 + -1;
              }
              lVar22 = plVar20[0x12];
              *(int *)(lVar22 + 8 + (longlong)iVar16 * 0x18) = iVar15;
              if (iVar17 < 0) {
                iVar17 = iVar15 + -1;
              }
              puVar29 = (undefined1 *)(lVar22 + (longlong)iVar17 * 0x18);
            }
            else {
              puVar29 = &DAT_14011eb68;
              DAT_14011eb70 = iVar15;
            }
            *(int *)(puVar29 + 8) = iVar15;
          }
          FUN_140078bf0((longlong *)param_1,0,iVar3,iVar2,1,(undefined8 *)&DAT_140106e40,0);
          iVar15 = (int)plVar20[0x13];
          if (iVar15 < *(int *)((longlong)plVar20 + 0x9c)) {
            lVar28 = (longlong)iVar15;
            *(int *)(plVar20 + 0x13) = iVar15 + 1;
            lVar22 = plVar20[0x12];
            *(undefined4 *)(lVar22 + lVar28 * 0x18) = 0x5f;
            *(int *)(lVar22 + 4 + lVar28 * 0x18) = iVar27;
            *(undefined4 *)(lVar22 + 8 + lVar28 * 0x18) = 3;
            *(int *)(lVar22 + 0xc + lVar28 * 0x18) = iVar13;
            *(undefined8 *)(lVar22 + 0x10 + lVar28 * 0x18) = 0;
          }
          else {
            iVar15 = FUN_1400535b0((longlong)plVar20,0x5f,iVar27,3,iVar13);
          }
          if (*(char *)(*plVar20 + 99) == '\0') {
            if (iVar15 < 0) {
              iVar15 = (int)plVar20[0x13] + -1;
            }
            FUN_1400537b0(plVar20,(longlong)iVar15 * 0x18 + plVar20[0x12],(longlong *)&DAT_140106d81
                          ,0);
          }
          iVar15 = (int)plVar20[0x13];
          lVar22 = (longlong)iVar15;
          if (iVar15 < *(int *)((longlong)plVar20 + 0x9c)) {
            *(int *)(plVar20 + 0x13) = iVar15 + 1;
            lVar28 = plVar20[0x12];
            *(undefined4 *)(lVar28 + lVar22 * 0x18) = 0x7d;
            *(undefined4 *)(lVar28 + 4 + lVar22 * 0x18) = param_4;
            *(int *)(lVar28 + 8 + lVar22 * 0x18) = param_5;
            *(undefined4 *)(lVar28 + 0xc + lVar22 * 0x18) = 0;
            *(undefined8 *)(lVar28 + 0x10 + lVar22 * 0x18) = 0;
          }
          else {
            FUN_1400535b0((longlong)plVar20,0x7d,param_4,param_5,0);
          }
          iVar15 = (int)plVar20[0x13];
          lVar22 = (longlong)iVar15;
          if (iVar15 < *(int *)((longlong)plVar20 + 0x9c)) {
            *(int *)(plVar20 + 0x13) = iVar15 + 1;
            lVar28 = plVar20[0x12];
            *(undefined4 *)(lVar28 + lVar22 * 0x18) = 0x7e;
            *(undefined4 *)(lVar28 + 4 + lVar22 * 0x18) = param_4;
            *(int *)(lVar28 + 8 + lVar22 * 0x18) = iVar13;
            *(int *)(lVar28 + 0xc + lVar22 * 0x18) = param_5;
            *(undefined8 *)(lVar28 + 0x10 + lVar22 * 0x18) = 0;
          }
          else {
            FUN_1400535b0((longlong)plVar20,0x7e,param_4,iVar13,param_5);
          }
          iVar15 = (int)plVar20[0x13];
          if (0 < (longlong)iVar15) {
            *(undefined2 *)(plVar20[0x12] + -0x16 + (longlong)iVar15 * 0x18) = 8;
          }
          puVar29 = &DAT_14011eb68;
          if (*(char *)(*plVar20 + 99) == '\0') {
            iVar16 = iVar15 + -1;
            if (-1 < local_c0) {
              iVar16 = local_c0;
            }
            puVar29 = (undefined1 *)((longlong)iVar16 * 0x18 + plVar20[0x12]);
          }
          *(int *)(puVar29 + 8) = iVar15;
        }
LAB_1400c2d47:
        puVar35 = (undefined8 *)puVar35[5];
      } while (puVar35 != (undefined8 *)0x0);
    }
    if ((param_3 == (undefined8 *)0x0) && (bVar12)) {
      iVar18 = (int)plVar20[0x13];
      lVar22 = (longlong)iVar18;
      if (iVar18 < *(int *)((longlong)plVar20 + 0x9c)) {
        *(int *)(plVar20 + 0x13) = iVar18 + 1;
        lVar28 = plVar20[0x12];
        *(undefined4 *)(lVar28 + lVar22 * 0x18) = 0x60;
        *(int *)(lVar28 + 4 + lVar22 * 0x18) = param_6;
        *(int *)(lVar28 + 8 + lVar22 * 0x18) = iVar2;
        *(undefined4 *)(lVar28 + 0xc + lVar22 * 0x18) = 0;
        *(undefined8 *)(lVar28 + 0x10 + lVar22 * 0x18) = 0;
      }
      else {
        FUN_1400535b0((longlong)plVar20,0x60,param_6,iVar2,0);
      }
      iVar18 = (int)plVar20[0x13];
      if (iVar18 < *(int *)((longlong)plVar20 + 0x9c)) {
        lVar28 = (longlong)iVar18;
        *(int *)(plVar20 + 0x13) = iVar18 + 1;
        lVar22 = plVar20[0x12];
        *(undefined4 *)(lVar22 + lVar28 * 0x18) = 0x14;
        *(int *)(lVar22 + 4 + lVar28 * 0x18) = iVar2;
        puVar35 = (undefined8 *)(lVar22 + 8 + lVar28 * 0x18);
        *puVar35 = 0;
        puVar35[1] = 0;
      }
      else {
        iVar18 = FUN_1400535b0((longlong)plVar20,0x14,iVar2,0,0);
      }
      iVar34 = (int)plVar20[0x13];
      lVar22 = (longlong)iVar34;
      if (iVar34 < *(int *)((longlong)plVar20 + 0x9c)) {
        *(int *)(plVar20 + 0x13) = iVar34 + 1;
        lVar28 = plVar20[0x12];
        *(undefined8 *)(lVar28 + lVar22 * 0x18) = 0x49;
        *(int *)(lVar28 + 8 + lVar22 * 0x18) = iVar1;
        *(undefined4 *)(lVar28 + 0xc + lVar22 * 0x18) = 0;
        *(undefined8 *)(lVar28 + 0x10 + lVar22 * 0x18) = 0;
      }
      else {
        FUN_1400535b0((longlong)plVar20,0x49,0,iVar1,0);
      }
      iVar34 = (int)plVar20[0x13];
      if (iVar34 < *(int *)((longlong)plVar20 + 0x9c)) {
        lVar28 = (longlong)iVar34;
        *(int *)(plVar20 + 0x13) = iVar34 + 1;
        lVar22 = plVar20[0x12];
        *(undefined4 *)(lVar22 + lVar28 * 0x18) = 0x5f;
        *(int *)(lVar22 + 4 + lVar28 * 0x18) = iVar27;
        *(undefined4 *)(lVar22 + 8 + lVar28 * 0x18) = 3;
        *(int *)(lVar22 + 0xc + lVar28 * 0x18) = iVar13;
        *(undefined8 *)(lVar22 + 0x10 + lVar28 * 0x18) = 0;
      }
      else {
        iVar34 = FUN_1400535b0((longlong)plVar20,0x5f,iVar27,3,iVar13);
      }
      if (*(char *)(*plVar20 + 99) == '\0') {
        if (iVar34 < 0) {
          iVar34 = (int)plVar20[0x13] + -1;
        }
        FUN_1400537b0(plVar20,(longlong)iVar34 * 0x18 + plVar20[0x12],(longlong *)&DAT_140106d81,0);
      }
      iVar34 = (int)plVar20[0x13];
      lVar22 = (longlong)iVar34;
      if (iVar34 < *(int *)((longlong)plVar20 + 0x9c)) {
        *(int *)(plVar20 + 0x13) = iVar34 + 1;
        lVar28 = plVar20[0x12];
        *(undefined4 *)(lVar28 + lVar22 * 0x18) = 0x7d;
        *(undefined4 *)(lVar28 + 4 + lVar22 * 0x18) = param_4;
        *(int *)(lVar28 + 8 + lVar22 * 0x18) = param_5;
        *(undefined4 *)(lVar28 + 0xc + lVar22 * 0x18) = 0;
        *(undefined8 *)(lVar28 + 0x10 + lVar22 * 0x18) = 0;
      }
      else {
        FUN_1400535b0((longlong)plVar20,0x7d,param_4,param_5,0);
      }
      iVar34 = (int)plVar20[0x13];
      lVar22 = (longlong)iVar34;
      if (iVar34 < *(int *)((longlong)plVar20 + 0x9c)) {
        *(int *)(plVar20 + 0x13) = iVar34 + 1;
        lVar28 = plVar20[0x12];
        *(undefined4 *)(lVar28 + lVar22 * 0x18) = 0x7e;
        *(undefined4 *)(lVar28 + 4 + lVar22 * 0x18) = param_4;
        *(int *)(lVar28 + 8 + lVar22 * 0x18) = iVar13;
        *(int *)(lVar28 + 0xc + lVar22 * 0x18) = param_5;
        *(undefined8 *)(lVar28 + 0x10 + lVar22 * 0x18) = 0;
      }
      else {
        FUN_1400535b0((longlong)plVar20,0x7e,param_4,iVar13,param_5);
      }
      iVar34 = (int)plVar20[0x13];
      if (0 < (longlong)iVar34) {
        *(undefined2 *)(plVar20[0x12] + -0x16 + (longlong)iVar34 * 0x18) = 8;
      }
      if (*(char *)(*plVar20 + 99) == '\0') {
        iVar27 = iVar34 + -1;
        if (-1 < iVar18) {
          iVar27 = iVar18;
        }
        puVar29 = (undefined1 *)((longlong)iVar27 * 0x18 + plVar20[0x12]);
      }
      else {
        puVar29 = &DAT_14011eb68;
      }
      *(int *)(puVar29 + 8) = iVar34;
    }
  }
  else {
    uVar19 = (**(code **)(uVar21 + 0x1f8))
                       (*(undefined8 *)(uVar21 + 0x200),0x1c,pbVar10,0,
                        *(undefined8 *)(*(longlong *)(uVar9 + 0x20) + (longlong)iVar34 * 0x20),
                        param_1[0x2a]);
    if (uVar19 == 1) {
      uVar31 = 0x17;
    }
    else {
      if ((uVar19 & 0xfffffffd) == 0) {
        if (uVar19 != 0) {
          return;
        }
        pbVar10 = (byte *)*param_2;
        goto joined_r0x0001400c2bdc;
      }
      uVar31 = 1;
    }
    FUN_1400117e0((longlong *)param_1);
    *(undefined4 *)(param_1 + 3) = uVar31;
  }
  return;
}

