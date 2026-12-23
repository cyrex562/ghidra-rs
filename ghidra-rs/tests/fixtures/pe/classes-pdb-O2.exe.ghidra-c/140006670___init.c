
void __thiscall
std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::__init
          (basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> *this,
          wchar_t *param_1,ulong64 param_2,ulong64 param_3)

{
  ulonglong uVar1;
  uchar *puVar2;
  ulonglong uVar3;
  
  if (0x7ffffffffffffff5 < param_3) {
                    /* WARNING: Subroutine does not return */
    __throw_length_error();
  }
  if (param_3 < 0xb) {
    (this->field0_0x0).__padding1_917_ =
         (__compressed_pair_padding<std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::__rep,1>
          )((char)param_3 * '\x02');
    puVar2 = (uchar *)((longlong)&(this->field0_0x0).__rep_ + 2);
    (this->field0_0x0).__padding1_917_ =
         (__compressed_pair_padding<std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::__rep,1>
          )((char)param_2 * '\x02');
  }
  else {
    uVar1 = (param_3 & 0x7ffffffffffffffc) + 4;
    uVar3 = 0xe;
    if (uVar1 != 0xc) {
      uVar3 = uVar1;
    }
    puVar2 = operator_new(uVar3 * 2);
    *(ulonglong *)&(this->field0_0x0).__rep_ = uVar3 | 1;
    *(ulong64 *)((longlong)&(this->field0_0x0).__rep_ + 8) = param_3;
    *(uchar **)((longlong)&(this->field0_0x0).__rep_ + 0x10) = puVar2;
    *(ulong64 *)((longlong)&(this->field0_0x0).__rep_ + 8) = param_2;
  }
  memmoveFast(puVar2,(uchar *)param_1,param_2 * 2);
  (puVar2 + param_2 * 2)[0] = '\0';
  (puVar2 + param_2 * 2)[1] = '\0';
  return;
}

