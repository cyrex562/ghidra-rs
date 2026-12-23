
void __thiscall
std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::basic_string
          (basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *this,
          basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *param_1,
          ulong64 param_2,ulong64 param_3,allocator<char> *param_4)

{
  byte bVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  uchar *puVar4;
  longlong lVar5;
  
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
  if (uVar2 - param_2 < param_3) {
    param_3 = uVar2 - param_2;
  }
  if (0xfffffffffffffff6 < param_3) {
                    /* WARNING: Subroutine does not return */
    __throw_length_error();
  }
  lVar5 = *(longlong *)((longlong)&(param_1->field0_0x0).__rep_ + 0x10);
  if (param_3 < 0x17) {
    (this->field0_0x0).__padding1_917_ =
         (__compressed_pair_padding<std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::__rep,1>
          )((char)param_3 * '\x02');
    puVar4 = (uchar *)((longlong)&(this->field0_0x0).__rep_ + 1);
  }
  else {
    uVar3 = (param_3 & 0xfffffffffffffff8) + 8;
    uVar2 = 0x1a;
    if (uVar3 != 0x18) {
      uVar2 = uVar3;
    }
    puVar4 = operator_new(uVar2);
    *(ulonglong *)&(this->field0_0x0).__rep_ = uVar2 | 1;
    *(ulong64 *)((longlong)&(this->field0_0x0).__rep_ + 8) = param_3;
    *(uchar **)((longlong)&(this->field0_0x0).__rep_ + 0x10) = puVar4;
  }
  if ((bVar1 & 1) == 0) {
    lVar5 = (longlong)&(param_1->field0_0x0).__rep_ + 1;
  }
  memmoveFast(puVar4,(uchar *)(lVar5 + param_2),param_3);
  puVar4[param_3] = '\0';
  return;
}

