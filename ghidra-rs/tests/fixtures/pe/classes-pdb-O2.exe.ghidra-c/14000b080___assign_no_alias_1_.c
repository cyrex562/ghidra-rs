
basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> * __thiscall
std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::
__assign_no_alias<1>
          (basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> *this,
          wchar_t *param_1,ulong64 param_2)

{
  ulonglong uVar1;
  
  if (param_2 < 0xb) {
    (this->field0_0x0).__padding1_917_ =
         (__compressed_pair_padding<std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::__rep,1>
          )((char)param_2 * '\x02');
    memmoveFast((uchar *)((longlong)&(this->field0_0x0).__rep_ + 2),(uchar *)param_1,param_2 * 2);
    *(undefined2 *)((longlong)&(this->field0_0x0).__rep_ + param_2 * 2 + 2) = 0;
  }
  else {
    uVar1 = (ulonglong)((byte)(this->field0_0x0).__padding1_917_ >> 1);
    __grow_by_and_replace(this,10,param_2 - 10,uVar1,0,uVar1,param_2,param_1);
  }
  return this;
}

