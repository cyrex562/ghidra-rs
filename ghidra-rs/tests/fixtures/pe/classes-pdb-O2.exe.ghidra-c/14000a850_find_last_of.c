
ulong64 __thiscall
std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::
find_last_of(basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>
             *this,wchar_t *param_1,ulong64 param_2,ulong64 param_3)

{
  byte bVar1;
  longlong lVar2;
  ulonglong uVar3;
  longlong lVar4;
  longlong lVar5;
  ulonglong uVar6;
  ulong64 uVar7;
  
  bVar1 = *(byte *)&(this->field0_0x0).__rep_;
  if ((bVar1 & 1) == 0) {
    lVar5 = (longlong)&(this->field0_0x0).__rep_ + 2;
  }
  else {
    lVar5 = *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 0x10);
  }
  if (param_3 != 0) {
    if ((bVar1 & 1) == 0) {
      uVar6 = (ulonglong)(bVar1 >> 1);
    }
    else {
      uVar6 = *(ulonglong *)((longlong)&(this->field0_0x0).__rep_ + 8);
    }
    uVar3 = param_2 + 1;
    if (uVar6 <= param_2) {
      uVar3 = uVar6;
    }
    if (uVar3 != 0) {
      lVar4 = lVar5 + uVar3 * 2;
      do {
        lVar2 = lVar4 + -2;
        lVar4 = lVar4 + -2;
        uVar7 = 0;
        do {
          if (param_1[uVar7] == *(wchar_t *)lVar2) {
            return lVar4 - lVar5 >> 1;
          }
          uVar7 = uVar7 + 1;
        } while (param_3 != uVar7);
      } while (lVar4 != lVar5);
    }
  }
  return 0xffffffffffffffff;
}

