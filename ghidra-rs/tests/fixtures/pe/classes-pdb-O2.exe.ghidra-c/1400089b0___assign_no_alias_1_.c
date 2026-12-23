
basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> * __thiscall
std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::
__assign_no_alias<1>
          (basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *this,
          char *param_1,ulong64 param_2)

{
  __compressed_pair_padding<std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::__rep,1>
  _Var1;
  void *pvVar2;
  ulonglong uVar3;
  uchar *puVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  
  if (param_2 < 0x17) {
    (this->field0_0x0).__padding1_917_ =
         (__compressed_pair_padding<std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::__rep,1>
          )((char)param_2 * '\x02');
    memmoveFast((uchar *)((longlong)&(this->field0_0x0).__rep_ + 1),(uchar *)param_1,param_2);
    (&(this->field0_0x0).__padding1_917_)[param_2 + 1] =
         (__compressed_pair_padding<std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::__rep,1>
          )0x0;
  }
  else {
    if (0xfffffffffffffff6 < param_2) {
                    /* WARNING: Subroutine does not return */
      __throw_length_error();
    }
    uVar5 = 0x16;
    if (((byte)(this->field0_0x0).__padding1_917_ & 1) != 0) {
      uVar5 = (*(ulonglong *)&(this->field0_0x0).__rep_ & 0xfffffffffffffffe) - 1;
    }
    uVar3 = uVar5 * 2;
    if (uVar5 * 2 < param_2) {
      uVar3 = param_2;
    }
    uVar6 = 0xfffffffffffffff8;
    if (uVar5 < 0x7ffffffffffffff4) {
      uVar6 = (uVar3 & 0xfffffffffffffff8) + 8;
    }
    uVar5 = 0x1a;
    if (uVar6 != 0x18) {
      uVar5 = uVar6;
    }
    puVar4 = operator_new(uVar5);
    _Var1 = (this->field0_0x0).__padding1_917_;
    pvVar2 = *(void **)((longlong)&(this->field0_0x0).__rep_ + 0x10);
    memcpyFast(puVar4,(uchar *)param_1,param_2);
    puVar4[param_2] = '\0';
    if (((byte)_Var1 & 1) != 0) {
      operator_delete(pvVar2);
    }
    *(ulonglong *)&(this->field0_0x0).__rep_ = uVar5 | 1;
    *(ulong64 *)((longlong)&(this->field0_0x0).__rep_ + 8) = param_2;
    *(uchar **)((longlong)&(this->field0_0x0).__rep_ + 0x10) = puVar4;
  }
  return this;
}

