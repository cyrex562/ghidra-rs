
ulong64 __thiscall
std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::
find_first_not_of(basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *this,
                 char *param_1,ulong64 param_2,ulong64 param_3)

{
  void *pvVar1;
  ulonglong uVar2;
  longlong lVar3;
  bool bVar4;
  
  bVar4 = ((byte)(this->field0_0x0).__padding1_917_ & 1) != 0;
  lVar3 = (longlong)&(this->field0_0x0).__rep_ + 1;
  if (bVar4) {
    lVar3 = *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 0x10);
  }
  uVar2 = (ulonglong)((byte)(this->field0_0x0).__padding1_917_ >> 1);
  if (bVar4) {
    uVar2 = *(ulonglong *)((longlong)&(this->field0_0x0).__rep_ + 8);
  }
  if (param_2 < uVar2) {
    do {
      pvVar1 = memchr(param_1,(int)*(char *)(lVar3 + param_2),param_3);
      if (pvVar1 == (void *)0x0) {
        return param_2;
      }
      param_2 = param_2 + 1;
    } while (uVar2 != param_2);
  }
  return 0xffffffffffffffff;
}

