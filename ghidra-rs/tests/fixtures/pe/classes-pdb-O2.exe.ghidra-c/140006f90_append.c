
basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> * __thiscall
std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::append
          (basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *this,
          char *param_1,ulong64 param_2)

{
  ulonglong uVar1;
  ulong64 uVar2;
  ulong64 uVar3;
  longlong lVar4;
  longlong lVar5;
  
  uVar1 = *(ulonglong *)&(this->field0_0x0).__rep_;
  uVar2 = 0x16;
  if (((byte)(this->field0_0x0).__padding1_917_ & 1) != 0) {
    uVar2 = (uVar1 & 0xfffffffffffffffe) - 1;
  }
  if ((uVar1 & 1) == 0) {
    uVar3 = (ulong64)((uint)(uVar1 >> 1) & 0x7f);
  }
  else {
    uVar3 = *(ulong64 *)((longlong)&(this->field0_0x0).__rep_ + 8);
  }
  if (uVar2 - uVar3 < param_2) {
    __grow_by_and_replace(this,uVar2,(param_2 - uVar2) + uVar3,uVar3,uVar3,0,param_2,param_1);
  }
  else if (param_2 != 0) {
    if ((uVar1 & 1) == 0) {
      lVar5 = (longlong)&(this->field0_0x0).__rep_ + 1;
    }
    else {
      lVar5 = *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 0x10);
    }
    memmoveFast((uchar *)(lVar5 + uVar3),(uchar *)param_1,param_2);
    lVar4 = uVar3 + param_2;
    if (((byte)(this->field0_0x0).__padding1_917_ & 1) == 0) {
      (this->field0_0x0).__padding1_917_ =
           (__compressed_pair_padding<std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::__rep,1>
            )((char)lVar4 * '\x02');
    }
    else {
      *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 8) = lVar4;
    }
    *(undefined1 *)(lVar5 + lVar4) = 0;
  }
  return this;
}

