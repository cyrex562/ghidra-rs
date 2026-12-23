
basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> * __thiscall
std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::insert
          (basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *this,
          ulong64 param_1,ulong64 param_2,char param_3)

{
  byte bVar1;
  __compressed_pair_padding<std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::__rep,1>
  _Var2;
  uchar *puVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  uchar *puVar6;
  ulonglong uVar7;
  uchar *puVar8;
  uint uVar9;
  undefined7 in_register_00000089;
  ulonglong uVar10;
  longlong lVar11;
  
  uVar9 = (uint)CONCAT71(in_register_00000089,param_3);
  bVar1 = *(byte *)&(this->field0_0x0).__rep_;
  if ((bVar1 & 1) == 0) {
    uVar10 = (ulonglong)(bVar1 >> 1);
  }
  else {
    uVar10 = *(ulonglong *)((longlong)&(this->field0_0x0).__rep_ + 8);
  }
  if (uVar10 < param_1) {
                    /* WARNING: Subroutine does not return */
    __throw_out_of_range();
  }
  if (param_2 != 0) {
    uVar7 = *(ulonglong *)&(this->field0_0x0).__rep_;
    uVar4 = (uVar7 & 0xfffffffffffffffe) - 1;
    uVar5 = 0x16;
    if ((bVar1 & 1) != 0) {
      uVar5 = uVar4;
    }
    if (uVar5 - uVar10 < param_2) {
      uVar5 = param_2 + uVar10;
      if (0xfffffffffffffff6 < uVar5) {
                    /* WARNING: Subroutine does not return */
        __throw_length_error();
      }
      if ((uVar7 & 1) == 0) {
        uVar4 = 0x16;
      }
      uVar7 = uVar4 * 2;
      if (uVar4 * 2 < uVar5) {
        uVar7 = uVar5;
      }
      uVar5 = 0xfffffffffffffff8;
      if (uVar4 < 0x7ffffffffffffff4) {
        uVar5 = (uVar7 & 0xfffffffffffffff8) + 8;
      }
      uVar7 = 0x1a;
      if (uVar5 != 0x18) {
        uVar7 = uVar5;
      }
      puVar6 = operator_new(uVar7);
      _Var2 = (this->field0_0x0).__padding1_917_;
      puVar3 = *(uchar **)((longlong)&(this->field0_0x0).__rep_ + 0x10);
      puVar8 = (uchar *)((longlong)&(this->field0_0x0).__rep_ + 1);
      if (((byte)_Var2 & 1) != 0) {
        puVar8 = puVar3;
      }
      if (param_1 != 0) {
        memmoveFast(puVar6,puVar8,param_1);
      }
      if (uVar10 - param_1 != 0) {
        memmoveFast(puVar6 + param_2 + param_1,puVar8 + param_1,uVar10 - param_1);
      }
      if (((byte)_Var2 & 1) != 0) {
        operator_delete(puVar3);
      }
      *(ulonglong *)&(this->field0_0x0).__rep_ = uVar7 | 1;
      *(uchar **)((longlong)&(this->field0_0x0).__rep_ + 0x10) = puVar6;
      *(ulong64 *)((longlong)&(this->field0_0x0).__rep_ + 8) = param_2 + uVar10;
      uVar9 = (uint)(byte)param_3;
    }
    else {
      if ((uVar7 & 1) == 0) {
        puVar6 = (uchar *)((longlong)&(this->field0_0x0).__rep_ + 1);
      }
      else {
        puVar6 = *(uchar **)((longlong)&(this->field0_0x0).__rep_ + 0x10);
      }
      if (uVar10 - param_1 != 0) {
        memmoveFast(puVar6 + param_1 + param_2,puVar6 + param_1,uVar10 - param_1);
      }
    }
    fastMemset(puVar6 + param_1,uVar9,param_2);
    lVar11 = uVar10 + param_2;
    if (((byte)(this->field0_0x0).__padding1_917_ & 1) == 0) {
      (this->field0_0x0).__padding1_917_ =
           (__compressed_pair_padding<std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::__rep,1>
            )((char)lVar11 * '\x02');
    }
    else {
      *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 8) = lVar11;
    }
    puVar6[lVar11] = '\0';
  }
  return this;
}

