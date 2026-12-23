
undefined8 FUN_1400cbef0(longlong *param_1,longlong param_2)

{
  int iVar1;
  int *piVar2;
  longlong *plVar3;
  longlong lVar4;
  longlong lVar5;
  longlong *plVar6;
  undefined8 uVar7;
  longlong *plVar8;
  longlong lVar9;
  
  uVar7 = 1;
  if ((*(ushort *)(param_2 + 6) & 0x420) == 0) {
    piVar2 = *(int **)(param_2 + 0x28);
    if (piVar2 == (int *)0x0) {
      uVar7 = 2;
    }
    else {
      iVar1 = *piVar2;
      if (0 < (longlong)iVar1) {
        plVar3 = (longlong *)param_1[5];
        lVar4 = plVar3[2];
        lVar9 = 0;
        do {
          if ((*(longlong *)(piVar2 + lVar9 * 0x1c + 10) == lVar4) &&
             (lVar5 = *(longlong *)(piVar2 + lVar9 * 0x1c + 6), lVar5 != 0)) {
            plVar6 = *(longlong **)(*param_1 + 0x188);
            if (plVar6 != (longlong *)0x0) {
              if (*plVar6 == lVar5) {
                plVar8 = (longlong *)(*param_1 + 0x188);
              }
              else {
                do {
                  plVar8 = plVar6;
                  plVar6 = (longlong *)plVar8[3];
                  if (plVar6 == (longlong *)0x0) goto LAB_1400cbf40;
                } while (*plVar6 != lVar5);
                plVar8 = plVar8 + 3;
              }
              if (plVar3 != (longlong *)0x0) {
                *plVar8 = plVar6[3];
                plVar6[3] = *plVar3;
                *plVar3 = (longlong)plVar6;
                *(int *)(plVar3 + 1) = (int)plVar3[1] + 1;
              }
            }
          }
LAB_1400cbf40:
          lVar9 = lVar9 + 1;
        } while (lVar9 != iVar1);
      }
      FUN_14008a4b0(param_1,param_2);
      uVar7 = 0;
    }
  }
  return uVar7;
}

