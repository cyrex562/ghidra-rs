
void __thiscall
std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::__init
          (basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *this,
          char *param_1,ulong64 param_2)

{
  ulonglong uVar1;
  uchar *puVar2;
  ulonglong uVar3;
  
  if (0xfffffffffffffff6 < param_2) {
                    /* WARNING: Subroutine does not return */
    __throw_length_error();
  }
  if (param_2 < 0x17) {
    (this->field0_0x0).__padding1_917_ =
         (__compressed_pair_padding<std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::__rep,1>
          )((char)param_2 * '\x02');
    puVar2 = (uchar *)((longlong)&(this->field0_0x0).__rep_ + 1);
  }
  else {
    uVar1 = (param_2 & 0xfffffffffffffff8) + 8;
    uVar3 = 0x1a;
    if (uVar1 != 0x18) {
      uVar3 = uVar1;
    }
    puVar2 = operator_new(uVar3);
    *(ulonglong *)&(this->field0_0x0).__rep_ = uVar3 | 1;
    *(ulong64 *)((longlong)&(this->field0_0x0).__rep_ + 8) = param_2;
    *(uchar **)((longlong)&(this->field0_0x0).__rep_ + 0x10) = puVar2;
  }
  memmoveFast(puVar2,(uchar *)param_1,param_2);
  puVar2[param_2] = '\0';
  return;
}

