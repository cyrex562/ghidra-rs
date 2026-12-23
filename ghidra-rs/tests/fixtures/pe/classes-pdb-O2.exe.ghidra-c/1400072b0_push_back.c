
void __thiscall
std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::push_back
          (basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *this,
          char param_1)

{
  byte bVar1;
  __compressed_pair_padding<std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::__rep,1>
  _Var2;
  uchar *puVar3;
  ulonglong uVar4;
  uchar *puVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  uchar *puVar8;
  ulong64 uVar9;
  
  bVar1 = *(byte *)&(this->field0_0x0).__rep_;
  if ((bVar1 & 1) == 0) {
    if (bVar1 != 0x2c) {
      uVar9 = (ulong64)(bVar1 >> 1);
      (this->field0_0x0).__padding1_917_ =
           (__compressed_pair_padding<std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::__rep,1>
            )(bVar1 + 2);
      puVar5 = (uchar *)((longlong)&(this->field0_0x0).__rep_ + 1);
      goto LAB_1400073bd;
    }
    uVar6 = 0x17;
    uVar9 = 0x16;
LAB_140007308:
    uVar4 = 0x16;
    if ((bVar1 & 1) != 0) {
      uVar4 = (*(ulonglong *)&(this->field0_0x0).__rep_ & 0xfffffffffffffffe) - 1;
    }
    uVar7 = uVar4 * 2;
    if (uVar4 * 2 < uVar6) {
      uVar7 = uVar6;
    }
    uVar6 = 0xfffffffffffffff8;
    if (uVar4 < 0x7ffffffffffffff4) {
      uVar6 = (uVar7 & 0xfffffffffffffff8) + 8;
    }
    uVar4 = 0x1a;
    if (uVar6 != 0x18) {
      uVar4 = uVar6;
    }
    puVar5 = operator_new(uVar4);
    _Var2 = (this->field0_0x0).__padding1_917_;
    puVar3 = *(uchar **)((longlong)&(this->field0_0x0).__rep_ + 0x10);
    puVar8 = (uchar *)((longlong)&(this->field0_0x0).__rep_ + 1);
    if (((byte)_Var2 & 1) != 0) {
      puVar8 = puVar3;
    }
    memmoveFast(puVar5,puVar8,uVar9);
    if (((byte)_Var2 & 1) != 0) {
      operator_delete(puVar3);
    }
    *(ulonglong *)&(this->field0_0x0).__rep_ = uVar4 | 1;
    *(uchar **)((longlong)&(this->field0_0x0).__rep_ + 0x10) = puVar5;
  }
  else {
    uVar9 = *(ulong64 *)((longlong)&(this->field0_0x0).__rep_ + 8);
    uVar6 = *(ulonglong *)&(this->field0_0x0).__rep_ & 0xfffffffffffffffe;
    if (uVar9 == uVar6 - 1) {
      uVar9 = uVar6 - 1;
      if (0xfffffffffffffff6 < uVar6) {
                    /* WARNING: Subroutine does not return */
        __throw_length_error();
      }
      goto LAB_140007308;
    }
    puVar5 = *(uchar **)((longlong)&(this->field0_0x0).__rep_ + 0x10);
  }
  *(ulong64 *)((longlong)&(this->field0_0x0).__rep_ + 8) = uVar9 + 1;
LAB_1400073bd:
  puVar5[uVar9] = param_1;
  puVar5[uVar9 + 1] = '\0';
  return;
}

