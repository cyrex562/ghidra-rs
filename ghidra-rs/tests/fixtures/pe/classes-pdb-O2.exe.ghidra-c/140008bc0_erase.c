
basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> * __thiscall
std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::erase
          (basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *this,
          ulong64 param_1,ulong64 param_2)

{
  byte bVar1;
  longlong lVar2;
  ulonglong uVar3;
  
  bVar1 = *(byte *)&(this->field0_0x0).__rep_;
  if ((bVar1 & 1) == 0) {
    uVar3 = (ulonglong)(bVar1 >> 1);
  }
  else {
    uVar3 = *(ulonglong *)((longlong)&(this->field0_0x0).__rep_ + 8);
  }
  if (uVar3 < param_1) {
                    /* WARNING: Subroutine does not return */
    __throw_out_of_range();
  }
  if (param_2 == 0xffffffffffffffff) {
    if ((bVar1 & 1) == 0) {
      lVar2 = (longlong)&(this->field0_0x0).__rep_ + 1;
      (this->field0_0x0).__padding1_917_ =
           (__compressed_pair_padding<std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::__rep,1>
            )((char)param_1 * '\x02');
    }
    else {
      lVar2 = *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 0x10);
      *(ulong64 *)((longlong)&(this->field0_0x0).__rep_ + 8) = param_1;
    }
    *(undefined1 *)(lVar2 + param_1) = 0;
  }
  else {
    __erase_external_with_move(this,param_1,param_2);
  }
  return this;
}

