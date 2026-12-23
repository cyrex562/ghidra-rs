
ulonglong FUN_1400242b0(longlong param_1,uint param_2,int param_3)

{
  int iVar1;
  ulonglong uVar2;
  longlong lVar3;
  longlong lVar4;
  undefined1 (*pauVar5) [16];
  int iVar6;
  int iVar7;
  longlong lVar8;
  longlong lVar9;
  int iVar10;
  int iVar11;
  longlong local_78 [3];
  longlong local_60;
  int local_58;
  undefined1 (*local_50) [16];
  int local_44;
  
  iVar6 = (int)((ulonglong)(param_2 + 0x1000) + 0xffffffff021 >> 0xc);
  if (iVar6 < *(int *)(param_1 + 0x28)) {
    lVar9 = *(longlong *)(*(longlong *)(param_1 + 0x30) + (longlong)iVar6 * 8);
    uVar2 = 0;
    if (lVar9 == 0) goto LAB_1400242fb;
  }
  else {
LAB_1400242fb:
    uVar2 = FUN_140025900(param_1,iVar6,&local_60);
    lVar9 = local_60;
    if (local_60 == 0) {
      return (ulonglong)((int)uVar2 + (uint)((int)uVar2 == 0));
    }
  }
  iVar7 = iVar6 * 0x1000 + -0x22;
  lVar3 = 0x88;
  if (iVar6 == 0) {
    iVar7 = 0;
  }
  else {
    lVar3 = 0;
  }
  if ((int)uVar2 != 0) {
    return uVar2;
  }
  pauVar5 = (undefined1 (*) [16])(lVar9 + lVar3);
  iVar6 = param_2 - iVar7;
  local_58 = iVar7;
  if (iVar6 == 1) {
    FUN_1400d1de0(pauVar5,0,0x8000 - lVar3);
  }
  if (*(int *)(pauVar5[-1] + (longlong)iVar6 * 4 + 0xc) == 0) goto LAB_140024493;
  iVar1 = *(int *)(param_1 + 0x58);
  local_44 = param_3;
  if (iVar1 != 0) {
    iVar10 = (int)((ulonglong)(iVar1 + 0x1000) + 0xffffffff021 >> 0xc);
    local_50 = pauVar5;
    if ((iVar10 < *(int *)(param_1 + 0x28)) &&
       (lVar3 = *(longlong *)(*(longlong *)(param_1 + 0x30) + (longlong)iVar10 * 8), lVar3 != 0)) {
      lVar4 = 0x88;
      if (iVar10 != 0) {
        lVar4 = 0;
      }
    }
    else {
      uVar2 = FUN_140025900(param_1,iVar10,local_78);
      pauVar5 = local_50;
      if ((local_78[0] == 0) || ((int)uVar2 != 0)) goto LAB_14002448f;
      lVar4 = 0x88;
      if (iVar10 != 0) {
        lVar4 = 0;
      }
      iVar1 = *(int *)(param_1 + 0x58);
      lVar3 = local_78[0];
    }
    iVar11 = iVar10 * 0x1000 + -0x22;
    lVar8 = 0;
    if (iVar10 == 0) {
      iVar11 = 0;
    }
    iVar1 = iVar1 - iVar11;
    do {
      if (iVar1 < (int)(uint)*(ushort *)(lVar3 + 0x4000 + lVar8 * 2)) {
        *(undefined2 *)(lVar3 + 0x4000 + lVar8 * 2) = 0;
      }
      if (iVar1 < (int)(uint)*(ushort *)(lVar3 + 0x4002 + lVar8 * 2)) {
        *(undefined2 *)(lVar3 + 0x4002 + lVar8 * 2) = 0;
      }
      lVar8 = lVar8 + 2;
    } while (lVar8 != 0x2000);
    lVar4 = lVar4 + (longlong)iVar1 * 4;
    FUN_1400d1de0((undefined1 (*) [16])(lVar3 + lVar4),0,(longlong)(0x4000 - (int)lVar4));
    pauVar5 = local_50;
  }
LAB_14002448f:
  param_3 = local_44;
LAB_140024493:
  uVar2 = (ulonglong)(param_3 * 0x17f & 0x1fff);
  if (*(short *)(lVar9 + 0x4000 + uVar2 * 2) != 0) {
    iVar7 = ~param_2 + iVar7;
    do {
      iVar7 = iVar7 + 1;
      if (iVar7 == 0) {
        FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,
                      0xf069);
        return 0xb;
      }
      uVar2 = (ulonglong)((int)uVar2 + 1U & 0x1fff);
    } while (*(short *)(lVar9 + 0x4000 + uVar2 * 2) != 0);
  }
  *(int *)(pauVar5[-1] + (longlong)iVar6 * 4 + 0xc) = param_3;
  *(short *)(lVar9 + 0x4000 + uVar2 * 2) = (short)iVar6;
  return 0;
}

