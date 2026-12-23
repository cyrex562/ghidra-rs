
void __thiscall
std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::__init
          (basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *this,
          ulong64 param_1,char param_2)

{
  ulonglong uVar1;
  uchar *puVar2;
  undefined7 in_register_00000081;
  ulonglong uVar3;
  
  if (0xfffffffffffffff6 < param_1) {
                    /* WARNING: Subroutine does not return */
    __throw_length_error();
  }
  if (param_1 < 0x17) {
    (this->field0_0x0).__padding1_917_ =
         (__compressed_pair_padding<std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::__rep,1>
          )((char)param_1 * '\x02');
    puVar2 = (uchar *)((longlong)&(this->field0_0x0).__rep_ + 1);
    if (param_1 == 0) goto LAB_140006834;
  }
  else {
    uVar1 = (param_1 & 0xfffffffffffffff8) + 8;
    uVar3 = 0x1a;
    if (uVar1 != 0x18) {
      uVar3 = uVar1;
    }
    puVar2 = operator_new(uVar3);
    *(ulonglong *)&(this->field0_0x0).__rep_ = uVar3 | 1;
    *(ulong64 *)((longlong)&(this->field0_0x0).__rep_ + 8) = param_1;
    *(uchar **)((longlong)&(this->field0_0x0).__rep_ + 0x10) = puVar2;
  }
  fastMemset(puVar2,(int)CONCAT71(in_register_00000081,param_2),param_1);
LAB_140006834:
  puVar2[param_1] = '\0';
  return;
}

