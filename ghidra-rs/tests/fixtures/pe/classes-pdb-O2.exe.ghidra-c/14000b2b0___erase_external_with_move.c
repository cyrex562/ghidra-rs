
void __thiscall
std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::
__erase_external_with_move
          (basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> *this,
          ulong64 param_1,ulong64 param_2)

{
  uchar *puVar1;
  __compressed_pair_padding<std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::__rep,1>
  _Var2;
  ulonglong uVar3;
  ulonglong uVar4;
  longlong lVar5;
  longlong lVar6;
  ulong64 uVar7;
  
  if (param_2 != 0) {
    _Var2 = *(__compressed_pair_padding<std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::__rep,1>
              *)&(this->field0_0x0).__rep_;
    if (((byte)_Var2 & 1) == 0) {
      uVar4 = (ulonglong)((byte)_Var2 >> 1);
      lVar6 = (longlong)&(this->field0_0x0).__rep_ + 2;
    }
    else {
      uVar4 = *(ulonglong *)((longlong)&(this->field0_0x0).__rep_ + 8);
      lVar6 = *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 0x10);
    }
    uVar3 = uVar4 - param_1;
    uVar7 = param_2;
    if (uVar3 < param_2) {
      uVar7 = uVar3;
    }
    if (param_2 < uVar3) {
      puVar1 = (uchar *)(lVar6 + param_1 * 2);
      memmoveFast(puVar1,puVar1 + uVar7 * 2,(uVar3 - uVar7) * 2);
      _Var2 = (this->field0_0x0).__padding1_917_;
    }
    lVar5 = uVar4 - uVar7;
    if (((byte)_Var2 & 1) == 0) {
      (this->field0_0x0).__padding1_917_ =
           (__compressed_pair_padding<std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::__rep,1>
            )((char)lVar5 * '\x02');
    }
    else {
      *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 8) = lVar5;
    }
    *(undefined2 *)(lVar6 + lVar5 * 2) = 0;
  }
  return;
}

