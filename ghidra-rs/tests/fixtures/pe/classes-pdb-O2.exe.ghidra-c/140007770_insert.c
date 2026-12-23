
__wrap_iter<char_*> __thiscall
std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::insert
          (basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *this,
          __wrap_iter<const_char_*> param_1,char param_2)

{
  byte bVar1;
  __compressed_pair_padding<std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::__rep,1>
  _Var2;
  uchar *puVar3;
  ulonglong uVar4;
  uchar *puVar5;
  ulonglong uVar6;
  ulong64 uVar7;
  ulonglong uVar8;
  uchar *puVar9;
  longlong lVar10;
  uchar *puVar11;
  ulonglong uVar12;
  
  bVar1 = *(byte *)&(this->field0_0x0).__rep_;
  uVar6 = *(ulonglong *)&(this->field0_0x0).__rep_;
  puVar5 = *(uchar **)((longlong)&(this->field0_0x0).__rep_ + 0x10);
  uVar4 = (uVar6 & 0xfffffffffffffffe) - 1;
  uVar8 = 0x16;
  if ((bVar1 & 1) == 0) {
    uVar12 = (ulonglong)(bVar1 >> 1);
  }
  else {
    uVar12 = *(ulonglong *)((longlong)&(this->field0_0x0).__rep_ + 8);
    uVar8 = uVar4;
  }
  puVar3 = (uchar *)((longlong)&(this->field0_0x0).__rep_ + 1);
  puVar11 = puVar5;
  if ((bVar1 & 1) == 0) {
    puVar11 = puVar3;
  }
  uVar7 = (longlong)param_1.__i_ - (longlong)puVar11;
  if (uVar8 == uVar12) {
    uVar8 = uVar12 + 1;
    if (0xfffffffffffffff6 < uVar8) {
                    /* WARNING: Subroutine does not return */
      __throw_length_error();
    }
    if ((uVar6 & 1) == 0) {
      uVar4 = 0x16;
    }
    uVar6 = uVar4 * 2;
    if (uVar4 * 2 < uVar8) {
      uVar6 = uVar8;
    }
    uVar8 = 0xfffffffffffffff8;
    if (uVar4 < 0x7ffffffffffffff4) {
      uVar8 = (uVar6 & 0xfffffffffffffff8) + 8;
    }
    uVar6 = 0x1a;
    if (uVar8 != 0x18) {
      uVar6 = uVar8;
    }
    puVar5 = operator_new(uVar6);
    _Var2 = (this->field0_0x0).__padding1_917_;
    puVar3 = *(uchar **)((longlong)&(this->field0_0x0).__rep_ + 0x10);
    puVar9 = puVar3;
    if (((byte)_Var2 & 1) == 0) {
      puVar9 = (uchar *)((longlong)&(this->field0_0x0).__rep_ + 1);
    }
    if ((uchar *)param_1.__i_ != puVar11) {
      memmoveFast(puVar5,puVar9,uVar7);
    }
    if (uVar12 - uVar7 != 0) {
      memmoveFast(puVar5 + uVar7 + 1,puVar9 + uVar7,uVar12 - uVar7);
    }
    if (((byte)_Var2 & 1) != 0) {
      operator_delete(puVar3);
    }
    *(ulonglong *)&(this->field0_0x0).__rep_ = uVar6 | 1;
    *(uchar **)((longlong)&(this->field0_0x0).__rep_ + 0x10) = puVar5;
    *(ulonglong *)((longlong)&(this->field0_0x0).__rep_ + 8) = uVar12 + 1;
  }
  else {
    if ((uVar6 & 1) == 0) {
      puVar5 = puVar3;
    }
    if (uVar12 - uVar7 != 0) {
      memmoveFast(puVar5 + uVar7 + 1,puVar5 + uVar7,uVar12 - uVar7);
    }
  }
  lVar10 = (longlong)&(this->field0_0x0).__rep_ + 1;
  puVar5[uVar7] = param_2;
  puVar5[uVar12 + 1] = '\0';
  bVar1 = *(byte *)&(this->field0_0x0).__rep_;
  if ((bVar1 & 1) == 0) {
    (this->field0_0x0).__padding1_917_ =
         (__compressed_pair_padding<std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::__rep,1>
          )((char)(uVar12 + 1) * '\x02');
  }
  else {
    *(ulonglong *)((longlong)&(this->field0_0x0).__rep_ + 8) = uVar12 + 1;
  }
  if ((bVar1 & 1) != 0) {
    lVar10 = *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 0x10);
  }
  return (__wrap_iter<char_*>)(char *)(lVar10 + uVar7);
}

