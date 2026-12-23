
void __thiscall
std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::
__erase_external_with_move
          (basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *this,
          ulong64 param_1,ulong64 param_2)

{
  __compressed_pair_padding<std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::__rep,1>
  _Var1;
  ulonglong uVar2;
  ulonglong uVar3;
  longlong lVar4;
  longlong lVar5;
  ulong64 uVar6;
  
  if (param_2 != 0) {
    _Var1 = *(__compressed_pair_padding<std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::__rep,1>
              *)&(this->field0_0x0).__rep_;
    if (((byte)_Var1 & 1) == 0) {
      uVar3 = (ulonglong)((byte)_Var1 >> 1);
      lVar5 = (longlong)&(this->field0_0x0).__rep_ + 1;
    }
    else {
      uVar3 = *(ulonglong *)((longlong)&(this->field0_0x0).__rep_ + 8);
      lVar5 = *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 0x10);
    }
    uVar2 = uVar3 - param_1;
    uVar6 = param_2;
    if (uVar2 < param_2) {
      uVar6 = uVar2;
    }
    if (param_2 < uVar2) {
      memmoveFast((uchar *)(lVar5 + param_1),(uchar *)(lVar5 + param_1) + uVar6,uVar2 - uVar6);
      _Var1 = (this->field0_0x0).__padding1_917_;
    }
    lVar4 = uVar3 - uVar6;
    if (((byte)_Var1 & 1) == 0) {
      (this->field0_0x0).__padding1_917_ =
           (__compressed_pair_padding<std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::__rep,1>
            )((char)lVar4 * '\x02');
    }
    else {
      *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 8) = lVar4;
    }
    *(undefined1 *)(lVar5 + lVar4) = 0;
  }
  return;
}

