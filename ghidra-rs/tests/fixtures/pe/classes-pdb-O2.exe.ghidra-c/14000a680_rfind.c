
ulong64 __thiscall
std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::rfind
          (basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> *this,
          wchar_t param_1,ulong64 param_2)

{
  longlong lVar1;
  longlong lVar2;
  ulong64 uVar3;
  ulonglong uVar4;
  longlong lVar5;
  longlong lVar6;
  ulonglong uVar7;
  bool bVar8;
  
  bVar8 = ((byte)(this->field0_0x0).__padding1_917_ & 1) != 0;
  lVar6 = (longlong)&(this->field0_0x0).__rep_ + 2;
  if (bVar8) {
    lVar6 = *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 0x10);
  }
  uVar7 = (ulonglong)((byte)(this->field0_0x0).__padding1_917_ >> 1);
  if (bVar8) {
    uVar7 = *(ulonglong *)((longlong)&(this->field0_0x0).__rep_ + 8);
  }
  uVar3 = 0xffffffffffffffff;
  if (uVar7 != 0) {
    uVar4 = param_2 + 1;
    if (uVar7 <= param_2) {
      uVar4 = uVar7;
    }
    lVar5 = uVar4 * 2;
    do {
      if (lVar5 == 0) {
        return 0xffffffffffffffff;
      }
      lVar1 = lVar5 + -2;
      lVar2 = lVar5 + -2;
      lVar5 = lVar1;
    } while (*(wchar_t *)(lVar6 + lVar2) != param_1);
    uVar3 = lVar1 >> 1;
  }
  return uVar3;
}

