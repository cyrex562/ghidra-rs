
basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> * __thiscall
std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::append
          (basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *this,
          basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *param_1,
          ulong64 param_2,ulong64 param_3)

{
  byte bVar1;
  ulonglong uVar2;
  ulong64 uVar3;
  longlong lVar4;
  ulong64 uVar5;
  longlong lVar6;
  
  bVar1 = *(byte *)&(param_1->field0_0x0).__rep_;
  if ((bVar1 & 1) == 0) {
    uVar2 = (ulonglong)(bVar1 >> 1);
  }
  else {
    uVar2 = *(ulonglong *)((longlong)&(param_1->field0_0x0).__rep_ + 8);
  }
  if (uVar2 < param_2) {
                    /* WARNING: Subroutine does not return */
    __throw_out_of_range();
  }
  if ((bVar1 & 1) == 0) {
    lVar6 = (longlong)&(param_1->field0_0x0).__rep_ + 1;
  }
  else {
    lVar6 = *(longlong *)((longlong)&(param_1->field0_0x0).__rep_ + 0x10);
  }
  if (uVar2 - param_2 < param_3) {
    param_3 = uVar2 - param_2;
  }
  uVar2 = *(ulonglong *)&(this->field0_0x0).__rep_;
  uVar3 = 0x16;
  if (((byte)(this->field0_0x0).__padding1_917_ & 1) != 0) {
    uVar3 = (uVar2 & 0xfffffffffffffffe) - 1;
  }
  if ((uVar2 & 1) == 0) {
    uVar5 = (ulong64)((uint)(uVar2 >> 1) & 0x7f);
  }
  else {
    uVar5 = *(ulong64 *)((longlong)&(this->field0_0x0).__rep_ + 8);
  }
  if (uVar3 - uVar5 < param_3) {
    __grow_by_and_replace
              (this,uVar3,(param_3 - uVar3) + uVar5,uVar5,uVar5,0,param_3,(char *)(lVar6 + param_2))
    ;
  }
  else if (param_3 != 0) {
    if ((uVar2 & 1) == 0) {
      lVar4 = (longlong)&(this->field0_0x0).__rep_ + 1;
    }
    else {
      lVar4 = *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 0x10);
    }
    memmoveFast((uchar *)(lVar4 + uVar5),(uchar *)(lVar6 + param_2),param_3);
    lVar6 = uVar5 + param_3;
    if (((byte)(this->field0_0x0).__padding1_917_ & 1) == 0) {
      (this->field0_0x0).__padding1_917_ =
           (__compressed_pair_padding<std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::__rep,1>
            )((char)lVar6 * '\x02');
    }
    else {
      *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 8) = lVar6;
    }
    *(undefined1 *)(lVar4 + lVar6) = 0;
  }
  return this;
}

