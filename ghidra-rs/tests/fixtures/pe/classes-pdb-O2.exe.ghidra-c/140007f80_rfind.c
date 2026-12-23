
ulong64 __thiscall
std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::rfind
          (basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *this,
          char param_1,ulong64 param_2)

{
  longlong lVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  longlong lVar4;
  bool bVar5;
  
  bVar5 = ((byte)(this->field0_0x0).__padding1_917_ & 1) != 0;
  lVar4 = (longlong)&(this->field0_0x0).__rep_ + 1;
  if (bVar5) {
    lVar4 = *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 0x10);
  }
  uVar2 = (ulonglong)((byte)(this->field0_0x0).__padding1_917_ >> 1);
  if (bVar5) {
    uVar2 = *(ulonglong *)((longlong)&(this->field0_0x0).__rep_ + 8);
  }
  if (uVar2 != 0) {
    uVar3 = param_2 + 1;
    if (uVar2 <= param_2) {
      uVar3 = uVar2;
    }
    while (uVar3 != 0) {
      uVar2 = uVar3 - 1;
      lVar1 = uVar3 - 1;
      uVar3 = uVar2;
      if (*(char *)(lVar4 + lVar1) == param_1) {
        return uVar2;
      }
    }
  }
  return 0xffffffffffffffff;
}

