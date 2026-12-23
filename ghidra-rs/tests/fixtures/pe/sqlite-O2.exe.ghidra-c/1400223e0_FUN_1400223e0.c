
void FUN_1400223e0(longlong *param_1,int param_2)

{
  longlong *plVar1;
  longlong lVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  
  plVar1 = (longlong *)param_1[1];
  plVar1[1] = *param_1;
  lVar2 = *(longlong *)(*plVar1 + 0x118);
  *(int *)(lVar2 + 0x1c) = param_2;
  if (-1 < param_2) {
                    /* WARNING: Could not recover jumptable at 0x00014002240d. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    (*DAT_14011caf8)(*(undefined8 *)(lVar2 + 0x40));
    return;
  }
  uVar3 = (longlong)param_2 * -0x400;
  uVar4 = (longlong)*(int *)(lVar2 + 0x28) + (longlong)*(int *)(lVar2 + 0x24);
  if ((uVar3 | uVar4) >> 0x20 == 0) {
    uVar3 = (uVar3 & 0xffffffff) / (uVar4 & 0xffffffff);
  }
  else {
    uVar3 = (longlong)uVar3 / (longlong)uVar4;
  }
  uVar4 = 1000000000;
  if ((longlong)uVar3 < 1000000000) {
    uVar4 = uVar3;
  }
                    /* WARNING: Could not recover jumptable at 0x00014002244d. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_14011caf8)(*(undefined8 *)(lVar2 + 0x40),uVar4);
  return;
}

