
ulong64 __thiscall
std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::rfind
          (basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> *this,
          wchar_t *param_1,ulong64 param_2,ulong64 param_3)

{
  longlong lVar1;
  short *psVar2;
  longlong lVar3;
  longlong lVar4;
  ulong64 uVar5;
  ulong64 uVar6;
  longlong lVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  longlong lVar10;
  longlong lVar11;
  bool bVar12;
  
  bVar12 = ((byte)(this->field0_0x0).__padding1_917_ & 1) != 0;
  lVar4 = (longlong)&(this->field0_0x0).__rep_ + 2;
  if (bVar12) {
    lVar4 = *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 0x10);
  }
  uVar9 = (ulonglong)((byte)(this->field0_0x0).__padding1_917_ >> 1);
  if (bVar12) {
    uVar9 = *(ulonglong *)((longlong)&(this->field0_0x0).__rep_ + 8);
  }
  if (uVar9 < param_2) {
    param_2 = uVar9;
  }
  uVar8 = param_2 + param_3;
  if (uVar9 - param_2 <= param_3) {
    uVar8 = uVar9;
  }
  lVar1 = lVar4 + uVar8 * 2;
  lVar11 = lVar1;
  if (param_3 - 1 < uVar8) {
    lVar10 = lVar1;
    while (lVar10 != lVar4 + param_3 * 2 + -2) {
      lVar7 = lVar10 + -2;
      lVar10 = lVar10 + -2;
      if (*(wchar_t *)lVar7 == param_1[param_3 - 1]) {
        lVar7 = -2;
        do {
          if (param_3 * -2 == lVar7) {
            lVar11 = lVar10 + param_3 * -2 + 2;
            goto LAB_14000a793;
          }
          psVar2 = (short *)(lVar10 + lVar7);
          lVar3 = lVar7 + param_3 * 2 + -2;
          lVar7 = lVar7 + -2;
        } while (*psVar2 == *(short *)((longlong)param_1 + lVar3));
      }
    }
  }
LAB_14000a793:
  uVar6 = lVar11 - lVar4 >> 1;
  uVar5 = 0xffffffffffffffff;
  if (lVar11 != lVar1) {
    uVar5 = uVar6;
  }
  if (param_3 == 0) {
    uVar5 = uVar6;
  }
  return uVar5;
}

