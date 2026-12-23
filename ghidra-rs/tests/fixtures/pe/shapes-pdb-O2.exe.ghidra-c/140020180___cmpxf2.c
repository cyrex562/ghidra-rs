
compiler_rt_comparef_Order __cdecl __cmpxf2(float10 *param_1,float10 *param_2)

{
  ushort uVar1;
  ushort uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  compiler_rt_comparef_Order cVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  
  uVar3 = *(ulonglong *)param_1;
  uVar1 = *(ushort *)((longlong)param_1 + 8);
  cVar5 = gt;
  if (SBORROW8(0,uVar3) || (~uVar1 & 0x7fff) != 0) {
    uVar4 = *(ulonglong *)param_2;
    uVar2 = *(ushort *)((longlong)param_2 + 8);
    if ((~uVar2 & 0x7fff) != 0 || uVar4 == 0x8000000000000000) {
      if (((((uVar2 | uVar1) & 0x7fff) == 0 && uVar3 == 0) && uVar4 == 0) ||
         (uVar3 == uVar4 && uVar1 == uVar2)) {
        cVar5 = eq;
      }
      else if ((uVar1 & 0x8000) == (uVar2 & 0x8000)) {
        uVar7 = (ulonglong)(*(uint *)((longlong)param_2 + 8) & 0xffff);
        uVar6 = (ulonglong)(*(uint *)((longlong)param_1 + 8) & 0xffff);
        cVar5 = -(ulonglong)
                 (((uVar1 & 0x8000) != 0) !=
                 (uVar6 < uVar7 || uVar6 - uVar7 < (ulonglong)(uVar3 < uVar4))) | gt;
      }
      else {
        cVar5 = (ulonglong)((short)uVar2 <= (short)uVar1) * 2 + lt;
      }
    }
  }
  return cVar5;
}

