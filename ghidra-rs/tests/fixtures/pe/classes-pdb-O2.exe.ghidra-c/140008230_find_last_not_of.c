
ulong64 __thiscall
std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::
find_last_not_of(basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *this,
                char *param_1,ulong64 param_2,ulong64 param_3)

{
  ulonglong uVar1;
  void *pvVar2;
  ulonglong uVar3;
  longlong lVar4;
  bool bVar5;
  
  bVar5 = ((byte)(this->field0_0x0).__padding1_917_ & 1) != 0;
  lVar4 = (longlong)&(this->field0_0x0).__rep_ + 1;
  if (bVar5) {
    lVar4 = *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 0x10);
  }
  uVar1 = (ulonglong)((byte)(this->field0_0x0).__padding1_917_ >> 1);
  if (bVar5) {
    uVar1 = *(ulonglong *)((longlong)&(this->field0_0x0).__rep_ + 8);
  }
  uVar3 = param_2 + 1;
  if (uVar1 <= param_2) {
    uVar3 = uVar1;
  }
  do {
    if (uVar3 == 0) {
      return 0xffffffffffffffff;
    }
    pvVar2 = memchr(param_1,(int)*(char *)(lVar4 + (uVar3 - 1)),param_3);
    uVar3 = uVar3 - 1;
  } while (pvVar2 != (void *)0x0);
  return uVar3;
}

