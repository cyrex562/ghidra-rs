
basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> * __thiscall
std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::append
          (basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *this,
          ulong64 param_1,char param_2)

{
  __compressed_pair_padding<std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::__rep,1>
  _Var1;
  uchar *puVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  uchar *puVar5;
  ulonglong uVar6;
  uchar *puVar7;
  ulong64 uVar8;
  uint uVar9;
  undefined7 in_register_00000081;
  longlong lVar10;
  
  uVar9 = (uint)CONCAT71(in_register_00000081,param_2);
  if (param_1 != 0) {
    uVar6 = *(ulonglong *)&(this->field0_0x0).__rep_;
    uVar3 = (uVar6 & 0xfffffffffffffffe) - 1;
    uVar4 = 0x16;
    if (((byte)(this->field0_0x0).__padding1_917_ & 1) != 0) {
      uVar4 = uVar3;
    }
    if ((uVar6 & 1) == 0) {
      uVar8 = (ulong64)((uint)(uVar6 >> 1) & 0x7f);
    }
    else {
      uVar8 = *(ulong64 *)((longlong)&(this->field0_0x0).__rep_ + 8);
    }
    if (uVar4 - uVar8 < param_1) {
      uVar4 = uVar8 + param_1;
      if (0xfffffffffffffff6 < uVar4) {
                    /* WARNING: Subroutine does not return */
        __throw_length_error();
      }
      if ((uVar6 & 1) == 0) {
        uVar3 = 0x16;
      }
      uVar6 = uVar3 * 2;
      if (uVar3 * 2 < uVar4) {
        uVar6 = uVar4;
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
      puVar2 = *(uchar **)((longlong)&(this->field0_0x0).__rep_ + 0x10);
      if (uVar8 != 0) {
        puVar7 = (uchar *)((longlong)&(this->field0_0x0).__rep_ + 1);
        if (((byte)_Var1 & 1) != 0) {
          puVar7 = puVar2;
        }
        memmoveFast(puVar5,puVar7,uVar8);
      }
      if (((byte)_Var1 & 1) != 0) {
        operator_delete(puVar2);
      }
      *(ulonglong *)&(this->field0_0x0).__rep_ = uVar6 | 1;
      *(uchar **)((longlong)&(this->field0_0x0).__rep_ + 0x10) = puVar5;
      *(ulong64 *)((longlong)&(this->field0_0x0).__rep_ + 8) = uVar8;
      uVar9 = (uint)(byte)param_2;
    }
    else if ((uVar6 & 1) == 0) {
      puVar5 = (uchar *)((longlong)&(this->field0_0x0).__rep_ + 1);
    }
    else {
      puVar5 = *(uchar **)((longlong)&(this->field0_0x0).__rep_ + 0x10);
    }
    lVar10 = uVar8 + param_1;
    fastMemset(puVar5 + uVar8,uVar9,param_1);
    if (((byte)(this->field0_0x0).__padding1_917_ & 1) == 0) {
      (this->field0_0x0).__padding1_917_ =
           (__compressed_pair_padding<std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::__rep,1>
            )((char)lVar10 * '\x02');
    }
    else {
      *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 8) = lVar10;
    }
    puVar5[lVar10] = '\0';
  }
  return this;
}

