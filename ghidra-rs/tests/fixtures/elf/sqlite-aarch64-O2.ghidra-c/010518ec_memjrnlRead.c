
undefined8 memjrnlRead(long param_1,____u8 param_2,int param_3,long param_4)

{
  int iVar1;
  int iVar2;
  undefined8 uVar3;
  long lVar4;
  long lVar5;
  long *plVar6;
  int iVar7;
  
  if (*(long *)(param_1 + 0x18) < param_4 + param_3) {
    uVar3 = 0x20a;
  }
  else {
    if ((param_4 == 0) || (*(long *)(param_1 + 0x28) != param_4)) {
      lVar5 = 0;
      plVar6 = (long *)(param_1 + 0x10);
      do {
        plVar6 = (long *)*plVar6;
        if (plVar6 == (long *)0x0) break;
        lVar5 = lVar5 + *(int *)(param_1 + 8);
      } while (lVar5 <= param_4);
    }
    else {
      plVar6 = *(long **)(param_1 + 0x30);
    }
    lVar4 = (long)*(int *)(param_1 + 8);
    lVar5 = 0;
    if (lVar4 != 0) {
      lVar5 = param_4 / lVar4;
    }
    lVar5 = param_4 - lVar5 * lVar4;
    iVar2 = *(int *)(param_1 + 8) - (int)lVar5;
    iVar7 = param_3 - iVar2;
    iVar1 = param_3;
    if (iVar2 <= param_3) {
      iVar1 = iVar2;
    }
    memcpyFast(param_2,(____const_u8)((long)plVar6 + lVar5 + 8),(long)iVar1);
    if ((-1 < iVar7) && (plVar6 = (long *)*plVar6, iVar7 != 0 && plVar6 != (long *)0x0)) {
      param_2 = param_2 + iVar1;
      do {
        iVar1 = *(int *)(param_1 + 8);
        iVar2 = iVar7 - iVar1;
        if (iVar1 <= iVar7) {
          iVar7 = iVar1;
        }
        memcpyFast(param_2,(____const_u8)(plVar6 + 1),(long)iVar7);
      } while (((-1 < iVar2) && (plVar6 = (long *)*plVar6, iVar2 != 0)) &&
              (param_2 = param_2 + iVar7, iVar7 = iVar2, plVar6 != (long *)0x0));
    }
    uVar3 = 0;
    lVar5 = 0;
    if (plVar6 != (long *)0x0) {
      lVar5 = param_4 + param_3;
    }
    *(long *)(param_1 + 0x28) = lVar5;
    *(long **)(param_1 + 0x30) = plVar6;
  }
  return uVar3;
}

