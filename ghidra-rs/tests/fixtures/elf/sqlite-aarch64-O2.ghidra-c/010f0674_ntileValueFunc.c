
void ntileValueFunc(undefined8 *param_1)

{
  ushort uVar1;
  int iVar2;
  long *plVar3;
  long *plVar4;
  long lVar5;
  long lVar6;
  long lVar7;
  long lVar8;
  long lVar9;
  
  if ((*(ushort *)(param_1[2] + 8) >> 0xd & 1) == 0) {
    plVar3 = (long *)createAggContext(param_1,0x18);
  }
  else {
    plVar3 = *(long **)(param_1[2] + 0x10);
  }
  if ((plVar3 != (long *)0x0) && (lVar5 = plVar3[1], 0 < lVar5)) {
    iVar2 = 0;
    if (lVar5 != 0) {
      iVar2 = (int)(*plVar3 / lVar5);
    }
    if (iVar2 == 0) {
      plVar4 = (long *)*param_1;
      if ((*(ushort *)(plVar4 + 1) & 0x2400) != 0) goto LAB_010f0748;
      *plVar4 = plVar3[2] + 1;
      *(undefined2 *)(plVar4 + 1) = 4;
    }
    else {
      lVar6 = (long)iVar2;
      lVar7 = (long)(iVar2 + 1);
      lVar5 = *plVar3 - lVar6 * lVar5;
      lVar8 = plVar3[2];
      lVar9 = lVar5 * lVar7;
      if (lVar8 < lVar9) {
        lVar5 = 0;
        if (lVar7 != 0) {
          lVar5 = lVar8 / lVar7;
        }
        plVar4 = (long *)*param_1;
        uVar1 = *(ushort *)(plVar4 + 1);
      }
      else {
        lVar7 = 0;
        if (lVar6 != 0) {
          lVar7 = (lVar8 - lVar9) / lVar6;
        }
        plVar4 = (long *)*param_1;
        uVar1 = *(ushort *)(plVar4 + 1);
        lVar5 = lVar5 + lVar7;
      }
      if ((uVar1 & 0x2400) != 0) {
LAB_010f0748:
        vdbeReleaseAndSetInt64(plVar4);
        return;
      }
      *plVar4 = lVar5 + 1;
      *(undefined2 *)(plVar4 + 1) = 4;
    }
  }
  return;
}

