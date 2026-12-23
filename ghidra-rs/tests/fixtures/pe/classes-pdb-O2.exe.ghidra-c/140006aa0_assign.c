
basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> * __thiscall
std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::assign
          (basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *this,
          ulong64 param_1,char param_2)

{
  uchar *puVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  undefined7 in_register_00000081;
  
  uVar2 = *(ulonglong *)&(this->field0_0x0).__rep_;
  uVar3 = (uVar2 & 0xfffffffffffffffe) - 1;
  uVar4 = 0x16;
  if (((byte)(this->field0_0x0).__padding1_917_ & 1) != 0) {
    uVar4 = uVar3;
  }
  if (uVar4 < param_1) {
    if (0xfffffffffffffff6 < param_1) {
                    /* WARNING: Subroutine does not return */
      __throw_length_error();
    }
    if ((uVar2 & 1) == 0) {
      uVar3 = 0x16;
    }
    uVar2 = uVar3 * 2;
    if (uVar3 * 2 < param_1) {
      uVar2 = param_1;
    }
    uVar4 = 0xfffffffffffffff8;
    if (uVar3 < 0x7ffffffffffffff4) {
      uVar4 = (uVar2 & 0xfffffffffffffff8) + 8;
    }
    uVar2 = 0x1a;
    if (uVar4 != 0x18) {
      uVar2 = uVar4;
    }
    puVar1 = operator_new(uVar2);
    if (((byte)(this->field0_0x0).__padding1_917_ & 1) != 0) {
      operator_delete(*(void **)((longlong)&(this->field0_0x0).__rep_ + 0x10));
    }
    *(ulonglong *)&(this->field0_0x0).__rep_ = uVar2 | 1;
    *(uchar **)((longlong)&(this->field0_0x0).__rep_ + 0x10) = puVar1;
    *(undefined8 *)((longlong)&(this->field0_0x0).__rep_ + 8) = 0;
  }
  else {
    if ((uVar2 & 1) == 0) {
      puVar1 = (uchar *)((longlong)&(this->field0_0x0).__rep_ + 1);
    }
    else {
      puVar1 = *(uchar **)((longlong)&(this->field0_0x0).__rep_ + 0x10);
    }
    if (param_1 == 0) goto LAB_140006b7d;
  }
  fastMemset(puVar1,(int)CONCAT71(in_register_00000081,param_2),param_1);
  uVar2 = (ulonglong)(byte)(this->field0_0x0).__padding1_917_;
LAB_140006b7d:
  if ((uVar2 & 1) == 0) {
    (this->field0_0x0).__padding1_917_ =
         (__compressed_pair_padding<std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::__rep,1>
          )((char)param_1 * '\x02');
  }
  else {
    *(ulong64 *)((longlong)&(this->field0_0x0).__rep_ + 8) = param_1;
  }
  puVar1[param_1] = '\0';
  return this;
}

