
ulong64 __thiscall
std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::
find_first_not_of(basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>
                  *this,wchar_t *param_1,ulong64 param_2,ulong64 param_3)

{
  ulong64 uVar1;
  wchar_t *pwVar2;
  ulong64 uVar3;
  longlong lVar4;
  ulonglong uVar5;
  bool bVar6;
  
  bVar6 = ((byte)(this->field0_0x0).__padding1_917_ & 1) != 0;
  lVar4 = (longlong)&(this->field0_0x0).__rep_ + 2;
  if (bVar6) {
    lVar4 = *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 0x10);
  }
  uVar5 = (ulonglong)((byte)(this->field0_0x0).__padding1_917_ >> 1);
  if (bVar6) {
    uVar5 = *(ulonglong *)((longlong)&(this->field0_0x0).__rep_ + 8);
  }
  uVar1 = 0xffffffffffffffff;
  if (param_2 < uVar5) {
    if (param_3 == 0) {
      uVar1 = param_2;
    }
    else {
      pwVar2 = (wchar_t *)(lVar4 + param_2 * 2);
      do {
        uVar3 = 0;
        while (param_1[uVar3] != *pwVar2) {
          uVar3 = uVar3 + 1;
          if (param_3 == uVar3) {
            return (longlong)pwVar2 - lVar4 >> 1;
          }
        }
        pwVar2 = pwVar2 + 1;
      } while (pwVar2 != (wchar_t *)(lVar4 + uVar5 * 2));
    }
  }
  return uVar1;
}

