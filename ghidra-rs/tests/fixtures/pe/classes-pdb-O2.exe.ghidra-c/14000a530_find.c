
ulong64 __thiscall
std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::find
          (basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> *this,
          wchar_t param_1,ulong64 param_2)

{
  ulong64 uVar1;
  wchar_t *pwVar2;
  longlong lVar3;
  longlong lVar4;
  ulonglong uVar5;
  bool bVar6;
  
  bVar6 = ((byte)(this->field0_0x0).__padding1_917_ & 1) != 0;
  lVar3 = (longlong)&(this->field0_0x0).__rep_ + 2;
  if (bVar6) {
    lVar3 = *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 0x10);
  }
  uVar5 = (ulonglong)((byte)(this->field0_0x0).__padding1_917_ >> 1);
  if (bVar6) {
    uVar5 = *(ulonglong *)((longlong)&(this->field0_0x0).__rep_ + 8);
  }
  uVar1 = 0xffffffffffffffff;
  lVar4 = param_2 - uVar5;
  if (param_2 < uVar5 || lVar4 == 0) {
    if (lVar4 != 0) {
      pwVar2 = (wchar_t *)(lVar3 + param_2 * 2);
      do {
        if (*pwVar2 == param_1) goto LAB_14000a580;
        pwVar2 = pwVar2 + 1;
        lVar4 = lVar4 + 1;
      } while (lVar4 != 0);
    }
    pwVar2 = (wchar_t *)0x0;
LAB_14000a580:
    uVar1 = -(ulonglong)(pwVar2 == (wchar_t *)0x0) | (longlong)pwVar2 - lVar3 >> 1;
  }
  return uVar1;
}

