
ulong64 __thiscall
std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::find
          (basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *this,
          char param_1,ulong64 param_2)

{
  byte bVar1;
  ulong64 uVar2;
  void *pvVar3;
  longlong lVar4;
  ulonglong uVar5;
  
  bVar1 = *(byte *)&(this->field0_0x0).__rep_;
  if ((bVar1 & 1) == 0) {
    uVar5 = (ulonglong)(bVar1 >> 1);
  }
  else {
    uVar5 = *(ulonglong *)((longlong)&(this->field0_0x0).__rep_ + 8);
  }
  uVar2 = 0xffffffffffffffff;
  if (param_2 <= uVar5) {
    if ((bVar1 & 1) == 0) {
      lVar4 = (longlong)&(this->field0_0x0).__rep_ + 1;
    }
    else {
      lVar4 = *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 0x10);
    }
    pvVar3 = memchr((void *)(lVar4 + param_2),(int)param_1,uVar5 - param_2);
    uVar2 = -(ulonglong)(pvVar3 == (void *)0x0) | (longlong)pvVar3 - lVar4;
  }
  return uVar2;
}

