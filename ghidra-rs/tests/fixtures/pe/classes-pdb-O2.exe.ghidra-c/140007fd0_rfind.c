
ulong64 __thiscall
std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::rfind
          (basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *this,
          char *param_1,ulong64 param_2,ulong64 param_3)

{
  longlong lVar1;
  char *pcVar2;
  longlong lVar3;
  longlong lVar4;
  ulong64 uVar5;
  longlong lVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  longlong lVar9;
  longlong lVar10;
  bool bVar11;
  
  bVar11 = ((byte)(this->field0_0x0).__padding1_917_ & 1) != 0;
  lVar4 = (longlong)&(this->field0_0x0).__rep_ + 1;
  if (bVar11) {
    lVar4 = *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 0x10);
  }
  uVar8 = (ulonglong)((byte)(this->field0_0x0).__padding1_917_ >> 1);
  if (bVar11) {
    uVar8 = *(ulonglong *)((longlong)&(this->field0_0x0).__rep_ + 8);
  }
  if (uVar8 < param_2) {
    param_2 = uVar8;
  }
  uVar7 = param_2 + param_3;
  if (uVar8 - param_2 <= param_3) {
    uVar7 = uVar8;
  }
  lVar1 = lVar4 + uVar7;
  lVar10 = lVar1;
  if ((param_3 != 0) && ((longlong)param_3 <= (longlong)uVar7)) {
    lVar9 = lVar1;
    while (lVar9 != lVar4 + (param_3 - 1)) {
      lVar6 = lVar9 + -1;
      lVar9 = lVar9 + -1;
      if (*(char *)lVar6 == param_1[param_3 - 1]) {
        lVar6 = -1;
        do {
          if (-lVar6 == param_3) {
            lVar10 = lVar9 + (1 - param_3);
            goto LAB_140008082;
          }
          pcVar2 = (char *)(lVar9 + lVar6);
          lVar3 = lVar6 + (param_3 - 1);
          lVar6 = lVar6 + -1;
        } while (*pcVar2 == param_1[lVar3]);
      }
    }
  }
LAB_140008082:
  uVar5 = 0xffffffffffffffff;
  if (lVar10 != lVar1) {
    uVar5 = lVar10 - lVar4;
  }
  if (param_3 == 0) {
    uVar5 = lVar10 - lVar4;
  }
  return uVar5;
}

