
void FUN_1400bde00(longlong *param_1,longlong *param_2,longlong param_3,longlong param_4,int param_5
                  )

{
  undefined8 *puVar1;
  ushort uVar2;
  int iVar3;
  longlong lVar4;
  longlong *plVar5;
  longlong lVar6;
  byte bVar7;
  int iVar8;
  int iVar9;
  longlong *plVar10;
  longlong lVar11;
  uint *puVar12;
  longlong lVar13;
  uint *puVar14;
  uint *puVar15;
  uint uVar16;
  int iVar17;
  undefined1 *puVar18;
  ulonglong uVar19;
  int iVar20;
  longlong lVar21;
  ulonglong uVar22;
  longlong *plVar23;
  
  lVar4 = *param_1;
  plVar5 = (longlong *)param_1[2];
  iVar17 = *(int *)((longlong)param_2 + 0x4c);
  plVar23 = param_2;
  do {
    if ((*plVar23 == 0) || (plVar23[7] == param_4)) goto LAB_1400bde58;
    plVar23 = (longlong *)plVar23[4];
  } while (plVar23 != (longlong *)0x0);
  plVar23 = (longlong *)0x0;
LAB_1400bde58:
  if ((param_4 != 0) && (param_5 != iVar17)) {
    if ((*(byte *)(param_3 + 0x30) & 0x80) == 0) {
      if (*(char *)((longlong)param_1 + 0x1f) == '\0') {
        iVar20 = (int)param_1[7] + 1;
        *(int *)(param_1 + 7) = iVar20;
      }
      else {
        bVar7 = *(char *)((longlong)param_1 + 0x1f) - 1;
        *(byte *)((longlong)param_1 + 0x1f) = bVar7;
        iVar20 = *(int *)((longlong)param_1 + (ulonglong)bVar7 * 4 + 200);
      }
      iVar9 = (int)plVar5[0x13];
      lVar11 = (longlong)iVar9;
      if (iVar9 < *(int *)((longlong)plVar5 + 0x9c)) {
        *(int *)(plVar5 + 0x13) = iVar9 + 1;
        lVar21 = plVar5[0x12];
        *(undefined4 *)(lVar21 + lVar11 * 0x18) = 0x8c;
        *(int *)(lVar21 + 4 + lVar11 * 0x18) = param_5;
        *(int *)(lVar21 + 8 + lVar11 * 0x18) = iVar20;
        *(undefined4 *)(lVar21 + 0xc + lVar11 * 0x18) = 0;
        *(undefined8 *)(lVar21 + 0x10 + lVar11 * 0x18) = 0;
      }
      else {
        FUN_1400535b0((longlong)plVar5,0x8c,param_5,iVar20,0);
      }
      iVar9 = (int)plVar5[0x13];
      lVar11 = (longlong)iVar9;
      if (iVar9 < *(int *)((longlong)plVar5 + 0x9c)) {
        *(int *)(plVar5 + 0x13) = iVar9 + 1;
        lVar21 = plVar5[0x12];
        *(undefined4 *)(lVar21 + lVar11 * 0x18) = 0x20;
        *(int *)(lVar21 + 4 + lVar11 * 0x18) = iVar17;
        *(undefined4 *)(lVar21 + 8 + lVar11 * 0x18) = 0;
        *(int *)(lVar21 + 0xc + lVar11 * 0x18) = iVar20;
        *(undefined8 *)(lVar21 + 0x10 + lVar11 * 0x18) = 0;
      }
      else {
        FUN_1400535b0((longlong)plVar5,0x20,iVar17,0,iVar20);
      }
      if (iVar20 != 0) {
        bVar7 = *(byte *)((longlong)param_1 + 0x1f);
        if ((ulonglong)bVar7 < 8) {
          *(byte *)((longlong)param_1 + 0x1f) = bVar7 + 1;
          *(int *)((longlong)param_1 + (ulonglong)bVar7 * 4 + 200) = iVar20;
        }
      }
    }
    else {
      plVar10 = (longlong *)(param_3 + 0x10);
      do {
        lVar11 = *plVar10;
        plVar10 = (longlong *)(lVar11 + 0x28);
      } while ((*(uint *)(lVar11 + 100) & 3) != 2);
      uVar2 = *(ushort *)(lVar11 + 0x5e);
      iVar20 = (int)param_1[7] + 1;
      uVar16 = (uint)uVar2;
      *(uint *)(param_1 + 7) = (int)param_1[7] + uVar16;
      if (uVar2 != 0) {
        uVar22 = 0;
        do {
          iVar9 = -1;
          if ((ulonglong)*(ushort *)(param_4 + 0x60) != 0) {
            uVar19 = 0;
            do {
              if (*(short *)(*(longlong *)(lVar11 + 8) + uVar22 * 2) ==
                  *(short *)(*(longlong *)(param_4 + 8) + uVar19 * 2)) {
                iVar9 = (int)(short)uVar19;
                break;
              }
              uVar19 = uVar19 + 1;
            } while (*(ushort *)(param_4 + 0x60) != uVar19);
          }
          iVar8 = iVar20 + (int)uVar22;
          iVar3 = (int)plVar5[0x13];
          lVar21 = (longlong)iVar3;
          if (iVar3 < *(int *)((longlong)plVar5 + 0x9c)) {
            *(int *)(plVar5 + 0x13) = iVar3 + 1;
            lVar13 = plVar5[0x12];
            *(undefined4 *)(lVar13 + lVar21 * 0x18) = 0x5c;
            *(int *)(lVar13 + 4 + lVar21 * 0x18) = param_5;
            *(int *)(lVar13 + 8 + lVar21 * 0x18) = iVar9;
            *(int *)(lVar13 + 0xc + lVar21 * 0x18) = iVar8;
            *(undefined8 *)(lVar13 + 0x10 + lVar21 * 0x18) = 0;
          }
          else {
            FUN_1400535b0((longlong)plVar5,0x5c,param_5,iVar9,iVar8);
          }
          uVar22 = uVar22 + 1;
        } while (uVar22 != uVar16);
      }
      iVar9 = (int)plVar5[0x13];
      if (iVar9 < *(int *)((longlong)plVar5 + 0x9c)) {
        lVar21 = (longlong)iVar9;
        *(int *)(plVar5 + 0x13) = iVar9 + 1;
        lVar11 = plVar5[0x12];
        *(undefined4 *)(lVar11 + lVar21 * 0x18) = 0x1f;
        *(int *)(lVar11 + 4 + lVar21 * 0x18) = iVar17;
        *(undefined4 *)(lVar11 + 8 + lVar21 * 0x18) = 0;
        *(int *)(lVar11 + 0xc + lVar21 * 0x18) = iVar20;
        *(undefined8 *)(lVar11 + 0x10 + lVar21 * 0x18) = 0;
      }
      else {
        iVar9 = FUN_1400535b0((longlong)plVar5,0x1f,iVar17,0,iVar20);
      }
      if (*(char *)(*plVar5 + 99) == '\0') {
        lVar11 = plVar5[0x12];
        *(undefined1 *)(lVar11 + 1 + (longlong)iVar9 * 0x18) = 0xfd;
        *(uint *)(lVar11 + 0x10 + (longlong)iVar9 * 0x18) = uVar16;
      }
      FUN_140073cc0(plVar5,0x45,0xb,2,0,(longlong *)"corrupt database",0xffffffff);
      plVar10 = (longlong *)param_1[0x14];
      if ((longlong *)param_1[0x14] == (longlong *)0x0) {
        plVar10 = param_1;
      }
      *(undefined1 *)((longlong)plVar10 + 0x21) = 1;
      if (*(char *)(*plVar5 + 99) == '\0') {
        iVar17 = (int)plVar5[0x13] + -1;
        if (-1 < iVar9) {
          iVar17 = iVar9;
        }
        puVar18 = (undefined1 *)((longlong)iVar17 * 0x18 + plVar5[0x12]);
      }
      else {
        puVar18 = &DAT_14011eb68;
      }
      *(int *)(puVar18 + 8) = (int)plVar5[0x13];
    }
  }
  puVar12 = (uint *)FUN_14007f310(lVar4,(int *)param_2[8],0);
  if (0 < *(short *)(param_3 + 0x36)) {
    lVar11 = 0xc;
    lVar21 = 0;
    do {
      if (*(char *)(*(longlong *)(param_3 + 8) + lVar11) == 'E') {
        iVar20 = (int)param_2[9] + (int)lVar21;
        iVar17 = (int)plVar5[0x13];
        lVar13 = (longlong)iVar17;
        if (iVar17 < *(int *)((longlong)plVar5 + 0x9c)) {
          *(int *)(plVar5 + 0x13) = iVar17 + 1;
          lVar6 = plVar5[0x12];
          *(undefined4 *)(lVar6 + lVar13 * 0x18) = 0x55;
          *(int *)(lVar6 + 4 + lVar13 * 0x18) = iVar20;
          puVar1 = (undefined8 *)(lVar6 + 8 + lVar13 * 0x18);
          *puVar1 = 0;
          puVar1[1] = 0;
        }
        else {
          FUN_1400535b0((longlong)plVar5,0x55,iVar20,0,0);
        }
      }
      lVar21 = lVar21 + 1;
      lVar11 = lVar11 + 0x18;
    } while (lVar21 < *(short *)(param_3 + 0x36));
  }
  puVar15 = (uint *)0x0;
  puVar14 = (uint *)FUN_14007f0d0(lVar4,(int *)plVar23[2],0);
  if ((char *)plVar23[3] != (char *)0x0) {
    puVar15 = (uint *)FUN_14007fd20(lVar4,(char *)plVar23[3],0,(undefined8 *)0x0);
  }
  FUN_140064240((undefined **)param_1,puVar12,puVar14,puVar15,2,(longlong)plVar23);
  return;
}

