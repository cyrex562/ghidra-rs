
void FUN_1400cc580(longlong *param_1)

{
  int iVar1;
  ulonglong *puVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  longlong *plVar6;
  longlong lVar7;
  longlong lVar8;
  uint uVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  
  if ((*(byte *)(param_1[2] + 9) & 0x20) == 0) {
    puVar2 = (ulonglong *)FUN_14000e330((longlong)param_1,0x18);
  }
  else {
    puVar2 = *(ulonglong **)(param_1[2] + 0x10);
  }
  if (puVar2 == (ulonglong *)0x0) {
    return;
  }
  uVar4 = puVar2[1];
  if ((longlong)uVar4 < 1) {
    return;
  }
  uVar5 = *puVar2;
  if ((uVar5 | uVar4) >> 0x20 == 0) {
    uVar3 = (uVar5 & 0xffffffff) / (uVar4 & 0xffffffff);
    iVar1 = (int)uVar3;
  }
  else {
    uVar3 = (longlong)uVar5 / (longlong)uVar4;
    iVar1 = (int)uVar3;
  }
  if (iVar1 == 0) {
    lVar7 = puVar2[2] + 1;
    plVar6 = (longlong *)*param_1;
    if ((*(byte *)((longlong)plVar6 + 9) & 0x24) != 0) goto LAB_1400cc690;
    *plVar6 = lVar7;
  }
  else {
    uVar10 = (ulonglong)(int)uVar3;
    lVar8 = uVar5 - uVar4 * uVar10;
    uVar9 = (int)uVar3 + 1;
    uVar11 = (ulonglong)(int)uVar9;
    lVar7 = lVar8 * uVar11;
    uVar4 = puVar2[2];
    uVar5 = uVar4 - lVar7;
    if ((longlong)uVar4 < lVar7) {
      if ((uVar4 | uVar11) >> 0x20 == 0) {
        uVar4 = (uVar4 & 0xffffffff) / (ulonglong)uVar9;
      }
      else {
        uVar4 = (longlong)uVar4 / (longlong)uVar11;
      }
      lVar7 = uVar4 + 1;
      plVar6 = (longlong *)*param_1;
      if ((*(byte *)((longlong)plVar6 + 9) & 0x24) != 0) goto LAB_1400cc690;
      *plVar6 = lVar7;
    }
    else {
      if ((uVar5 | uVar10) >> 0x20 == 0) {
        uVar5 = (uVar5 & 0xffffffff) / (uVar3 & 0xffffffff);
      }
      else {
        uVar5 = (longlong)uVar5 / (longlong)uVar10;
      }
      lVar7 = lVar8 + 1 + uVar5;
      plVar6 = (longlong *)*param_1;
      if ((*(byte *)((longlong)plVar6 + 9) & 0x24) != 0) {
LAB_1400cc690:
        FUN_140034420(plVar6,lVar7);
        return;
      }
      *plVar6 = lVar7;
    }
  }
  *(undefined2 *)(plVar6 + 1) = 4;
  return;
}

