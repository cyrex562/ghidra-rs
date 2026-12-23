
undefined8 renameTableSelectCb(long *param_1,long param_2)

{
  uint uVar1;
  ulong uVar2;
  long *plVar3;
  long lVar4;
  uint *puVar5;
  long *plVar6;
  long *plVar7;
  long lVar8;
  long lVar9;
  
  if ((*(ushort *)(param_2 + 6) & 0x420) != 0) {
    return 1;
  }
  puVar5 = *(uint **)(param_2 + 0x28);
  if (puVar5 == (uint *)0x0) {
    return 2;
  }
  uVar1 = *puVar5;
  if (0 < (int)uVar1) {
    plVar3 = (long *)param_1[5];
    uVar2 = 0;
    lVar4 = plVar3[2];
    do {
      if ((*(long *)(puVar5 + uVar2 * 0x1c + 10) == lVar4) &&
         (lVar8 = *(long *)(puVar5 + uVar2 * 0x1c + 6), lVar8 != 0)) {
        plVar6 = *(long **)(*param_1 + 0x188);
        if (plVar6 != (long *)0x0) {
          if (*plVar6 == lVar8) {
            plVar7 = (long *)(*param_1 + 0x188);
          }
          else {
            do {
              plVar7 = plVar6;
              plVar6 = (long *)plVar7[3];
              if (plVar6 == (long *)0x0) goto LAB_010effb4;
            } while (*plVar6 != lVar8);
            plVar7 = plVar7 + 3;
          }
          if (plVar3 != (long *)0x0) {
            *plVar7 = plVar6[3];
            lVar8 = plVar3[1];
            lVar9 = *plVar3;
            *plVar3 = (long)plVar6;
            plVar6[3] = lVar9;
            *(int *)(plVar3 + 1) = (int)lVar8 + 1;
          }
        }
      }
LAB_010effb4:
      uVar2 = uVar2 + 1;
    } while (uVar2 != uVar1);
  }
  renameWalkWith();
  return 0;
}

