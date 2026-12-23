
ulonglong FUN_140023830(longlong *param_1,undefined8 *param_2,longlong *param_3,longlong param_4)

{
  longlong lVar1;
  longlong lVar2;
  longlong lVar3;
  longlong lVar4;
  longlong lVar5;
  longlong lVar6;
  longlong lVar7;
  longlong lVar8;
  longlong lVar9;
  uint uVar10;
  int iVar11;
  undefined8 *puVar12;
  undefined8 uVar13;
  undefined8 *puVar14;
  ulonglong uVar15;
  ulonglong uVar16;
  ulonglong uVar17;
  int iVar18;
  longlong lVar19;
  longlong *plVar20;
  longlong *plVar21;
  
  uVar15 = (ulonglong)param_3 & 0xffffffff;
  iVar11 = *(int *)((longlong)param_1 + 0xc);
  if (((longlong)iVar11 < 1) || ((int)param_3 + param_4 <= (longlong)iVar11)) {
    if (0 < (int)param_3) {
      uVar17 = param_1[3];
      do {
        puVar12 = (undefined8 *)param_1[4];
        uVar10 = *(uint *)(param_1 + 1);
        uVar16 = (uVar17 | (longlong)(int)uVar10) >> 0x20;
        if (uVar16 == 0) {
          uVar17 = (uVar17 & 0xffffffff) % (ulonglong)uVar10;
        }
        else {
          uVar17 = (longlong)uVar17 % (longlong)(int)uVar10;
        }
        iVar11 = uVar10 - (int)uVar17;
        iVar18 = (int)uVar15;
        if (iVar18 < iVar11) {
          iVar11 = iVar18;
        }
        if (uVar17 == 0) {
          uVar13 = FUN_1400020d0(uVar16,0,param_3,param_4);
          if ((int)(uVar10 + 8) < 1) {
            return 0xc0a;
          }
          if ((int)uVar13 != 0) {
            return 0xc0a;
          }
          puVar14 = (undefined8 *)FUN_140002c10((ulonglong)(uVar10 + 8));
          if (puVar14 == (undefined8 *)0x0) {
            return 0xc0a;
          }
          *puVar14 = 0;
          if (puVar12 == (undefined8 *)0x0) {
            param_1[2] = (longlong)puVar14;
          }
          else {
            *puVar12 = puVar14;
          }
          param_1[4] = (longlong)puVar14;
          puVar12 = puVar14;
        }
        plVar20 = (longlong *)(longlong)iVar11;
        param_3 = plVar20;
        FUN_1400d2d90((undefined8 *)((longlong)puVar12 + uVar17 + 8),param_2,(ulonglong)plVar20);
        param_2 = (undefined8 *)((longlong)param_2 + (longlong)plVar20);
        uVar17 = param_1[3] + (longlong)plVar20;
        param_1[3] = uVar17;
        uVar15 = (ulonglong)(uint)(iVar18 - iVar11);
      } while (iVar18 - iVar11 != 0 && iVar11 <= iVar18);
    }
    uVar15 = 0;
  }
  else {
    lVar2 = *param_1;
    lVar9 = param_1[1];
    plVar20 = (longlong *)param_1[2];
    lVar3 = param_1[3];
    lVar4 = param_1[6];
    lVar7 = param_1[4];
    lVar8 = param_1[5];
    lVar1 = param_1[7];
    lVar5 = param_1[8];
    lVar6 = param_1[9];
    *param_1 = 0;
    param_1[1] = 0;
    param_1[2] = 0;
    param_1[3] = 0;
    param_1[4] = 0;
    param_1[5] = 0;
    uVar10 = *(uint *)(param_1 + 7);
    param_1[6] = 0;
    param_1[7] = 0;
    param_1[8] = 0;
    param_1[9] = 0;
    uVar10 = (**(code **)(lVar5 + 0x28))(lVar5,lVar6,param_1,uVar10 & 0x1087f7f,0);
    if (uVar10 == 0) {
      if (plVar20 != (longlong *)0x0) {
        lVar19 = 0;
        plVar21 = plVar20;
        iVar18 = (int)lVar9;
        do {
          if (lVar3 < iVar18 + lVar19) {
            iVar18 = (int)lVar3 - (int)lVar19;
          }
          uVar10 = (**(code **)(*param_1 + 0x18))(param_1,plVar21 + 1,iVar18,lVar19);
          if (uVar10 != 0) goto LAB_1400238f4;
          lVar19 = lVar19 + iVar18;
          plVar21 = (longlong *)*plVar21;
        } while (plVar21 != (longlong *)0x0);
        do {
          plVar21 = (longlong *)*plVar20;
          if (DAT_14011ca28 != 0) {
            iVar11 = (*DAT_14011ca60)(plVar20);
            DAT_14011e7a0 = DAT_14011e7a0 - iVar11;
            DAT_14011e7e8 = DAT_14011e7e8 + -1;
          }
          (*DAT_14011ca50)(plVar20);
          plVar20 = plVar21;
        } while (plVar21 != (longlong *)0x0);
      }
                    /* WARNING: Could not recover jumptable at 0x000140023b15. Too many branches */
                    /* WARNING: Treating indirect jump as call */
      uVar15 = (**(code **)(*param_1 + 0x18))
                         (param_1,param_2,(ulonglong)param_3 & 0xffffffff,param_4);
      return uVar15;
    }
LAB_1400238f4:
    uVar15 = (ulonglong)uVar10;
    if (*param_1 != 0) {
      (**(code **)(*param_1 + 8))(param_1);
    }
    *param_1 = lVar2;
    *(int *)(param_1 + 1) = (int)lVar9;
    *(int *)((longlong)param_1 + 0xc) = iVar11;
    param_1[2] = (longlong)plVar20;
    param_1[3] = lVar3;
    param_1[6] = lVar4;
    param_1[4] = lVar7;
    param_1[5] = lVar8;
    param_1[7] = lVar1;
    param_1[8] = lVar5;
    param_1[9] = lVar6;
  }
  return uVar15;
}

