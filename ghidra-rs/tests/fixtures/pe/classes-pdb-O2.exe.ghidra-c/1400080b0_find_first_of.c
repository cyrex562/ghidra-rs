
ulong64 __thiscall
std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::find_first_of
          (basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *this,
          char *param_1,ulong64 param_2,ulong64 param_3)

{
  ulong64 uVar1;
  char *pcVar2;
  ulonglong uVar3;
  char *pcVar4;
  longlong lVar5;
  bool bVar6;
  
  bVar6 = ((byte)(this->field0_0x0).__padding1_917_ & 1) != 0;
  lVar5 = (longlong)&(this->field0_0x0).__rep_ + 1;
  if (bVar6) {
    lVar5 = *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 0x10);
  }
  uVar3 = (ulonglong)((byte)(this->field0_0x0).__padding1_917_ >> 1);
  if (bVar6) {
    uVar3 = *(ulonglong *)((longlong)&(this->field0_0x0).__rep_ + 8);
  }
  uVar1 = 0xffffffffffffffff;
  if ((param_3 != 0) && (param_2 < uVar3)) {
    pcVar4 = (char *)(lVar5 + uVar3);
    pcVar2 = (char *)(lVar5 + param_2);
    do {
      uVar1 = 0;
      do {
        if (*pcVar2 == param_1[uVar1]) goto LAB_14000810a;
        uVar1 = uVar1 + 1;
      } while (param_3 != uVar1);
      pcVar2 = pcVar2 + 1;
    } while (pcVar2 != pcVar4);
    pcVar2 = pcVar4;
LAB_14000810a:
    uVar1 = 0xffffffffffffffff;
    if (pcVar2 != pcVar4) {
      uVar1 = (longlong)pcVar2 - lVar5;
    }
  }
  return uVar1;
}

