
ulong64 __thiscall
std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::
find_first_of(basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>
              *this,wchar_t *param_1,ulong64 param_2,ulong64 param_3)

{
  short *psVar1;
  ulong64 uVar2;
  short *psVar3;
  longlong lVar4;
  ulonglong uVar5;
  longlong lVar6;
  bool bVar7;
  
  bVar7 = ((byte)(this->field0_0x0).__padding1_917_ & 1) != 0;
  lVar4 = (longlong)&(this->field0_0x0).__rep_ + 2;
  if (bVar7) {
    lVar4 = *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 0x10);
  }
  uVar5 = (ulonglong)((byte)(this->field0_0x0).__padding1_917_ >> 1);
  if (bVar7) {
    uVar5 = *(ulonglong *)((longlong)&(this->field0_0x0).__rep_ + 8);
  }
  uVar2 = 0xffffffffffffffff;
  if ((param_3 != 0) && (param_2 < uVar5)) {
    psVar1 = (short *)(lVar4 + uVar5 * 2);
    psVar3 = (short *)(lVar4 + param_2 * 2);
    do {
      lVar6 = 0;
      do {
        if (*psVar3 == *(short *)((longlong)param_1 + lVar6)) goto LAB_14000a82c;
        lVar6 = lVar6 + 2;
      } while (param_3 * 2 != lVar6);
      psVar3 = psVar3 + 1;
    } while (psVar3 != psVar1);
    psVar3 = psVar1;
LAB_14000a82c:
    uVar2 = 0xffffffffffffffff;
    if (psVar3 != psVar1) {
      uVar2 = (longlong)psVar3 - lVar4 >> 1;
    }
  }
  return uVar2;
}

