
basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> * __thiscall
std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::append
          (basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *this,
          char *param_1)

{
  ulonglong uVar1;
  ulong64 uVar2;
  longlong lVar3;
  ulong64 uVar4;
  longlong lVar5;
  ulong64 uVar6;
  
  uVar2 = strlen(param_1);
  uVar1 = *(ulonglong *)&(this->field0_0x0).__rep_;
  uVar4 = 0x16;
  if (((byte)(this->field0_0x0).__padding1_917_ & 1) != 0) {
    uVar4 = (uVar1 & 0xfffffffffffffffe) - 1;
  }
  if ((uVar1 & 1) == 0) {
    uVar6 = (ulong64)((uint)(uVar1 >> 1) & 0x7f);
  }
  else {
    uVar6 = *(ulong64 *)((longlong)&(this->field0_0x0).__rep_ + 8);
  }
  if (uVar4 - uVar6 < uVar2) {
    __grow_by_and_replace(this,uVar4,(uVar2 - uVar4) + uVar6,uVar6,uVar6,0,uVar2,param_1);
  }
  else if (uVar2 != 0) {
    if ((uVar1 & 1) == 0) {
      lVar5 = (longlong)&(this->field0_0x0).__rep_ + 1;
    }
    else {
      lVar5 = *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 0x10);
    }
    memmoveFast((uchar *)(lVar5 + uVar6),(uchar *)param_1,uVar2);
    lVar3 = uVar2 + uVar6;
    if (((byte)(this->field0_0x0).__padding1_917_ & 1) == 0) {
      (this->field0_0x0).__padding1_917_ =
           (__compressed_pair_padding<std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::__rep,1>
            )((char)lVar3 * '\x02');
    }
    else {
      *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 8) = lVar3;
    }
    *(undefined1 *)(lVar5 + lVar3) = 0;
  }
  return this;
}

