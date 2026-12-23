
basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> * __thiscall
std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::
__assign_external(basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *this,
                 char *param_1,ulong64 param_2)

{
  __compressed_pair_padding<std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::__rep,1>
  _Var1;
  void *pvVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  uchar *puVar5;
  ulonglong uVar6;
  
  uVar6 = *(ulonglong *)&(this->field0_0x0).__rep_;
  uVar3 = (uVar6 & 0xfffffffffffffffe) - 1;
  uVar4 = 0x16;
  if (((byte)(this->field0_0x0).__padding1_917_ & 1) != 0) {
    uVar4 = uVar3;
  }
  if (uVar4 < param_2) {
    if (0xfffffffffffffff6 < param_2) {
                    /* WARNING: Subroutine does not return */
      __throw_length_error();
    }
    if ((uVar6 & 1) == 0) {
      uVar3 = 0x16;
    }
    uVar6 = uVar3 * 2;
    if (uVar3 * 2 < param_2) {
      uVar6 = param_2;
    }
    uVar4 = 0xfffffffffffffff8;
    if (uVar3 < 0x7ffffffffffffff4) {
      uVar4 = (uVar6 & 0xfffffffffffffff8) + 8;
    }
    uVar6 = 0x1a;
    if (uVar4 != 0x18) {
      uVar6 = uVar4;
    }
    puVar5 = operator_new(uVar6);
    _Var1 = (this->field0_0x0).__padding1_917_;
    pvVar2 = *(void **)((longlong)&(this->field0_0x0).__rep_ + 0x10);
    memcpyFast(puVar5,(uchar *)param_1,param_2);
    puVar5[param_2] = '\0';
    if (((byte)_Var1 & 1) != 0) {
      operator_delete(pvVar2);
    }
    *(ulonglong *)&(this->field0_0x0).__rep_ = uVar6 | 1;
    *(ulong64 *)((longlong)&(this->field0_0x0).__rep_ + 8) = param_2;
    *(uchar **)((longlong)&(this->field0_0x0).__rep_ + 0x10) = puVar5;
  }
  else {
    if ((uVar6 & 1) == 0) {
      puVar5 = (uchar *)((longlong)&(this->field0_0x0).__rep_ + 1);
    }
    else {
      puVar5 = *(uchar **)((longlong)&(this->field0_0x0).__rep_ + 0x10);
    }
    memmoveFast(puVar5,(uchar *)param_1,param_2);
    if (((byte)(this->field0_0x0).__padding1_917_ & 1) == 0) {
      (this->field0_0x0).__padding1_917_ =
           (__compressed_pair_padding<std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::__rep,1>
            )((char)param_2 * '\x02');
    }
    else {
      *(ulong64 *)((longlong)&(this->field0_0x0).__rep_ + 8) = param_2;
    }
    puVar5[param_2] = '\0';
  }
  return this;
}

