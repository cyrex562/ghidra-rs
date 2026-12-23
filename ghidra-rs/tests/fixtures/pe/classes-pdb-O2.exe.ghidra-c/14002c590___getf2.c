
compiler_rt_comparef_Order __cdecl __getf2(float16 *param_1,float16 *param_2)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  compiler_rt_comparef_Order *pcVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  
  uVar1 = *(ulonglong *)param_1;
  uVar2 = *(ulonglong *)((longlong)param_1 + 8);
  uVar3 = *(ulonglong *)((longlong)param_2 + 8);
  uVar7 = uVar2 & 0x7fffffffffffffff;
  uVar6 = uVar3 & 0x7fffffffffffffff;
  uVar4 = *(ulonglong *)param_2;
  if ((0x7fff000000000000 < uVar6 || 0x7fff000000000000 - uVar6 < (ulonglong)(uVar4 != 0)) ||
      (0x7fff000000000000 < uVar7 || 0x7fff000000000000 - uVar7 < (ulonglong)(uVar1 != 0))) {
    pcVar5 = &DAT_1400600c8;
    goto LAB_14002c641;
  }
  if ((uVar6 == 0 && uVar7 == 0) && (uVar4 == 0 && uVar1 == 0)) {
    pcVar5 = &DAT_1400600d8;
    goto LAB_14002c641;
  }
  if ((longlong)(uVar3 & uVar2) < 0) {
    if ((SBORROW8(uVar3,uVar2) != SBORROW8(uVar3 - uVar2,(ulonglong)(uVar4 < uVar1))) ==
        (longlong)((uVar3 - uVar2) - (ulonglong)(uVar4 < uVar1)) < 0) goto LAB_14002c626;
  }
  else if ((SBORROW8(uVar2,uVar3) != SBORROW8(uVar2 - uVar3,(ulonglong)(uVar1 < uVar4))) ==
           (longlong)((uVar2 - uVar3) - (ulonglong)(uVar1 < uVar4)) < 0) {
LAB_14002c626:
    pcVar5 = &DAT_1400600f8;
    if (uVar2 == uVar3 && uVar1 == uVar4) {
      pcVar5 = &DAT_1400600d8;
    }
    goto LAB_14002c641;
  }
  pcVar5 = &DAT_1400600e8;
LAB_14002c641:
  return -(ulonglong)((pcVar5[1] & gt) == eq) | *pcVar5;
}

