
ulong64 __thiscall
std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::
find_last_not_of(basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>
                 *this,wchar_t *param_1,ulong64 param_2,ulong64 param_3)

{
  longlong lVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  longlong lVar4;
  longlong lVar5;
  ulong64 uVar6;
  bool bVar7;
  
  bVar7 = ((byte)(this->field0_0x0).__padding1_917_ & 1) != 0;
  lVar5 = (longlong)&(this->field0_0x0).__rep_ + 2;
  if (bVar7) {
    lVar5 = *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 0x10);
  }
  uVar2 = (ulonglong)((byte)(this->field0_0x0).__padding1_917_ >> 1);
  if (bVar7) {
    uVar2 = *(ulonglong *)((longlong)&(this->field0_0x0).__rep_ + 8);
  }
  uVar3 = param_2 + 1;
  if (uVar2 <= param_2) {
    uVar3 = uVar2;
  }
  if (uVar3 != 0) {
    lVar4 = lVar5 + uVar3 * 2;
    do {
      lVar1 = lVar4 + -2;
      if (param_3 == 0) {
LAB_14000a9da:
        return lVar1 - lVar5 >> 1;
      }
      uVar6 = 0;
      while (param_1[uVar6] != *(wchar_t *)(lVar4 + -2)) {
        uVar6 = uVar6 + 1;
        if (param_3 == uVar6) goto LAB_14000a9da;
      }
      lVar4 = lVar1;
    } while (lVar1 != lVar5);
  }
  return 0xffffffffffffffff;
}

