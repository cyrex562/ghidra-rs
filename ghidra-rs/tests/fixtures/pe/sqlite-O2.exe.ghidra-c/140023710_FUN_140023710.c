
undefined8 FUN_140023710(longlong param_1,undefined8 *param_2,int param_3,ulonglong param_4)

{
  uint uVar1;
  int iVar2;
  int iVar3;
  undefined8 uVar4;
  longlong lVar5;
  ulonglong uVar6;
  undefined8 *puVar7;
  longlong *plVar8;
  int iVar9;
  longlong lVar10;
  
  lVar10 = (longlong)param_3 + param_4;
  uVar4 = 0x20a;
  if (lVar10 <= *(longlong *)(param_1 + 0x18)) {
    if ((param_4 == 0) || (*(ulonglong *)(param_1 + 0x28) != param_4)) {
      plVar8 = (longlong *)(param_1 + 0x10);
      lVar5 = 0;
      do {
        plVar8 = (longlong *)*plVar8;
        if (plVar8 == (longlong *)0x0) {
          plVar8 = (longlong *)0x0;
          break;
        }
        lVar5 = lVar5 + *(int *)(param_1 + 8);
      } while (lVar5 <= (longlong)param_4);
    }
    else {
      plVar8 = *(longlong **)(param_1 + 0x30);
    }
    uVar1 = *(uint *)(param_1 + 8);
    if ((param_4 | (longlong)(int)uVar1) >> 0x20 == 0) {
      uVar6 = (param_4 & 0xffffffff) % (ulonglong)uVar1;
    }
    else {
      uVar6 = (longlong)param_4 % (longlong)(int)uVar1;
    }
    iVar9 = uVar1 - (int)uVar6;
    iVar2 = iVar9;
    if (param_3 < iVar9) {
      iVar2 = param_3;
    }
    FUN_1400d2d90(param_2,(undefined8 *)((longlong)plVar8 + uVar6 + 8),(longlong)iVar2);
    iVar9 = param_3 - iVar9;
    if (((-1 < iVar9) && (plVar8 = (longlong *)*plVar8, iVar9 != 0)) && (plVar8 != (longlong *)0x0))
    {
      puVar7 = (undefined8 *)((longlong)param_2 + (longlong)iVar2);
      do {
        iVar2 = *(int *)(param_1 + 8);
        iVar3 = iVar2;
        if (iVar9 < iVar2) {
          iVar3 = iVar9;
        }
        FUN_1400d2d90(puVar7,plVar8 + 1,(longlong)iVar3);
        iVar9 = iVar9 - iVar2;
      } while (((-1 < iVar9) && (plVar8 = (longlong *)*plVar8, iVar9 != 0)) &&
              (puVar7 = (undefined8 *)((longlong)puVar7 + (longlong)iVar3),
              plVar8 != (longlong *)0x0));
    }
    if (plVar8 == (longlong *)0x0) {
      lVar10 = 0;
    }
    *(longlong *)(param_1 + 0x28) = lVar10;
    *(longlong **)(param_1 + 0x30) = plVar8;
    uVar4 = 0;
  }
  return uVar4;
}

