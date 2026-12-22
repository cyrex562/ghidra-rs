
ulong memjrnlWrite(undefined1 (*param_1) [16],void *param_2,int param_3,long param_4)

{
  uint uVar1;
  undefined8 *puVar2;
  undefined8 uVar3;
  undefined8 uVar4;
  undefined8 uVar5;
  undefined8 uVar6;
  undefined8 uVar7;
  long lVar8;
  undefined8 uVar9;
  int iVar10;
  uint uVar11;
  undefined8 *puVar12;
  long lVar13;
  ulong uVar14;
  long lVar15;
  long *plVar16;
  int iVar17;
  long *plVar18;
  size_t __n;
  long lVar19;
  
  if ((*(int *)(*param_1 + 0xc) < 1) || (param_3 + param_4 <= (long)*(int *)(*param_1 + 0xc))) {
    if (0 < param_3) {
      lVar15 = *(long *)(param_1[1] + 8);
      do {
        iVar17 = *(int *)(*param_1 + 8);
        puVar2 = *(undefined8 **)param_1[2];
        lVar15 = lVar15 % (long)iVar17;
        puVar12 = puVar2;
        if (lVar15 == 0) {
          iVar10 = sqlite3_initialize();
          if (((iVar10 != 0) || (iVar17 + 8 < 1)) ||
             (puVar12 = (undefined8 *)sqlite3Malloc(iVar17 + 8), puVar12 == (undefined8 *)0x0)) {
            return 0xc0a;
          }
          *puVar12 = 0;
          if (puVar2 == (undefined8 *)0x0) {
            *(undefined8 **)param_1[1] = puVar12;
          }
          else {
            *puVar2 = puVar12;
          }
          *(undefined8 **)param_1[2] = puVar12;
        }
        iVar17 = iVar17 - (int)lVar15;
        if (param_3 < iVar17) {
          iVar17 = param_3;
        }
        __n = (size_t)iVar17;
        param_3 = param_3 - iVar17;
        memcpy((void *)((long)puVar12 + lVar15 + 8),param_2,__n);
        lVar15 = *(long *)(param_1[1] + 8) + __n;
        *(long *)(param_1[1] + 8) = lVar15;
        param_2 = (void *)((long)param_2 + __n);
      } while (0 < param_3);
    }
    uVar14 = 0;
  }
  else {
    uVar3 = *(undefined8 *)param_1[2];
    uVar4 = *(undefined8 *)*param_1;
    plVar18 = *(long **)param_1[1];
    iVar17 = *(int *)(*param_1 + 8);
    uVar5 = *(undefined8 *)(param_1[2] + 8);
    uVar6 = *(undefined8 *)(*param_1 + 8);
    uVar7 = *(undefined8 *)param_1[3];
    lVar8 = *(long *)param_1[4];
    uVar9 = *(undefined8 *)(param_1[4] + 8);
    lVar15 = *(long *)(param_1[1] + 8);
    uVar1 = *(uint *)(param_1[3] + 8);
    *param_1 = (undefined1  [16])0x0;
    param_1[1] = (undefined1  [16])0x0;
    param_1[2] = (undefined1  [16])0x0;
    param_1[3] = (undefined1  [16])0x0;
    param_1[4] = (undefined1  [16])0x0;
    uVar11 = (**(code **)(lVar8 + 0x28))(lVar8,uVar9,param_1,uVar1 & 0x1087f7f,0);
    if (uVar11 == 0) {
      if (plVar18 != (long *)0x0) {
        lVar13 = (long)iVar17;
        lVar19 = 0;
        plVar16 = plVar18;
        do {
          if (lVar15 < lVar13 + lVar19) {
            iVar17 = (int)lVar15 - (int)lVar19;
          }
          uVar11 = (**(code **)(*(long *)*param_1 + 0x18))(param_1,plVar16 + 1,iVar17,lVar19);
          if (uVar11 != 0) goto LAB_0044e381;
          plVar16 = (long *)*plVar16;
          lVar13 = (long)iVar17;
          lVar19 = lVar19 + lVar13;
        } while (plVar16 != (long *)0x0);
        do {
          plVar16 = (long *)*plVar18;
          sqlite3_free(plVar18);
          plVar18 = plVar16;
        } while (plVar16 != (long *)0x0);
      }
                    /* WARNING: Could not recover jumptable at 0x0044e445. Too many branches */
                    /* WARNING: Treating indirect jump as call */
      uVar14 = (**(code **)(*(long *)*param_1 + 0x18))(param_1,param_2,param_3,param_4);
      return uVar14;
    }
LAB_0044e381:
    if (*(long *)*param_1 != 0) {
      (**(code **)(*(long *)*param_1 + 8))(param_1);
    }
    uVar14 = (ulong)uVar11;
    *(long **)param_1[1] = plVar18;
    *(undefined8 *)*param_1 = uVar4;
    *(long *)param_1[4] = lVar8;
    *(undefined8 *)(param_1[4] + 8) = uVar9;
    *(undefined8 *)(*param_1 + 8) = uVar6;
    *(long *)(param_1[1] + 8) = lVar15;
    *(undefined8 *)param_1[2] = uVar3;
    *(undefined8 *)(param_1[2] + 8) = uVar5;
    *(undefined8 *)param_1[3] = uVar7;
    *(uint *)(param_1[3] + 8) = uVar1;
  }
  return uVar14;
}

