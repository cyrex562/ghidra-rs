
ulong64 __thiscall
std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::find
          (basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> *this,
          wchar_t *param_1,ulong64 param_2,ulong64 param_3)

{
  wchar_t *pwVar1;
  ulonglong uVar2;
  longlong lVar3;
  ulong64 uVar4;
  wchar_t *pwVar5;
  longlong lVar6;
  longlong lVar7;
  bool bVar8;
  
  bVar8 = ((byte)(this->field0_0x0).__padding1_917_ & 1) != 0;
  lVar7 = (longlong)&(this->field0_0x0).__rep_ + 2;
  if (bVar8) {
    lVar7 = *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 0x10);
  }
  uVar2 = (ulonglong)((byte)(this->field0_0x0).__padding1_917_ >> 1);
  if (bVar8) {
    uVar2 = *(ulonglong *)((longlong)&(this->field0_0x0).__rep_ + 8);
  }
  uVar4 = 0xffffffffffffffff;
  if (param_2 <= uVar2) {
    if (param_3 == 0) {
      uVar4 = param_2;
    }
    else {
      pwVar1 = (wchar_t *)(lVar7 + uVar2 * 2);
      lVar3 = (longlong)(uVar2 * 2 + param_2 * -2) >> 1;
      pwVar5 = pwVar1;
      if ((longlong)param_3 <= lVar3) {
        pwVar5 = (wchar_t *)(lVar7 + param_2 * 2);
        do {
          lVar6 = lVar7 + ((uVar2 * 2 + -2) - (longlong)pwVar5);
          uVar4 = lVar3 + 1;
          while (*pwVar5 != *param_1) {
            pwVar5 = pwVar5 + 1;
            lVar6 = lVar6 + -2;
            uVar4 = uVar4 - 1;
            if (param_3 == uVar4) goto LAB_14000a654;
          }
          uVar4 = 0;
          while (pwVar5[uVar4] == param_1[uVar4]) {
            uVar4 = uVar4 + 1;
            if (param_3 == uVar4) goto LAB_14000a657;
          }
          pwVar5 = pwVar5 + 1;
          lVar3 = lVar6 >> 1;
        } while ((longlong)param_3 <= lVar3);
LAB_14000a654:
        pwVar5 = pwVar1;
      }
LAB_14000a657:
      uVar4 = 0xffffffffffffffff;
      if (pwVar5 != pwVar1) {
        uVar4 = (longlong)pwVar5 - lVar7 >> 1;
      }
    }
  }
  return uVar4;
}

