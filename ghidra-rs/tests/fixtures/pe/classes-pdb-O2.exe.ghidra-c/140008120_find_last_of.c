
ulong64 __thiscall
std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::find_last_of
          (basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *this,
          char *param_1,ulong64 param_2,ulong64 param_3)

{
  byte bVar1;
  longlong lVar2;
  ulonglong uVar3;
  void *pvVar4;
  ulonglong uVar5;
  
  bVar1 = *(byte *)&(this->field0_0x0).__rep_;
  if ((bVar1 & 1) == 0) {
    lVar2 = (longlong)&(this->field0_0x0).__rep_ + 1;
  }
  else {
    lVar2 = *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 0x10);
  }
  if (param_3 == 0) {
LAB_140008191:
    uVar5 = 0xffffffffffffffff;
  }
  else {
    if ((bVar1 & 1) == 0) {
      uVar3 = (ulonglong)(bVar1 >> 1);
    }
    else {
      uVar3 = *(ulonglong *)((longlong)&(this->field0_0x0).__rep_ + 8);
    }
    uVar5 = param_2 + 1;
    if (uVar3 <= param_2) {
      uVar5 = uVar3;
    }
    do {
      if (uVar5 == 0) goto LAB_140008191;
      pvVar4 = memchr(param_1,(int)*(char *)(lVar2 + (uVar5 - 1)),param_3);
      uVar5 = uVar5 - 1;
    } while (pvVar4 == (void *)0x0);
  }
  return uVar5;
}

