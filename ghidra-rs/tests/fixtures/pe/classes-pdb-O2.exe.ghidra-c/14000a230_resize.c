
void __thiscall
std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::resize
          (basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> *this,
          ulong64 param_1,wchar_t param_2)

{
  byte bVar1;
  __compressed_pair_padding<std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::__rep,1>
  _Var2;
  longlong lVar3;
  ulong64 uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  longlong lVar8;
  ulonglong uVar9;
  uint uVar10;
  undefined6 in_register_00000082;
  longlong lVar11;
  ulonglong uVar12;
  undefined1 auVar13 [16];
  undefined1 auVar14 [16];
  
  bVar1 = *(byte *)&(this->field0_0x0).__rep_;
  uVar7 = *(ulonglong *)((longlong)&(this->field0_0x0).__rep_ + 8);
  uVar5 = (ulonglong)(bVar1 >> 1);
  if ((bVar1 & 1) != 0) {
    uVar5 = uVar7;
  }
  uVar6 = param_1 - uVar5;
  if (param_1 < uVar5 || uVar6 == 0) {
    if ((bVar1 & 1) == 0) {
      (this->field0_0x0).__padding1_917_ =
           (__compressed_pair_padding<std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::__rep,1>
            )((char)param_1 * '\x02');
      lVar3 = (longlong)&(this->field0_0x0).__rep_ + 2;
    }
    else {
      lVar3 = *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 0x10);
      *(ulong64 *)((longlong)&(this->field0_0x0).__rep_ + 8) = param_1;
    }
    *(undefined2 *)(lVar3 + param_1 * 2) = 0;
    return;
  }
  uVar5 = *(ulonglong *)&(this->field0_0x0).__rep_;
  uVar4 = 10;
  if ((bVar1 & 1) != 0) {
    uVar4 = (uVar5 & 0xfffffffffffffffe) - 1;
  }
  _Var2 = SUB81(uVar5,0);
  if ((uVar5 & 1) == 0) {
    uVar7 = (ulonglong)((uint)(uVar5 >> 1) & 0x7f);
  }
  if (uVar4 - uVar7 < uVar6) {
    __grow_by(this,uVar4,(uVar6 - uVar4) + uVar7,uVar7,uVar7,0,0);
    *(ulonglong *)((longlong)&(this->field0_0x0).__rep_ + 8) = uVar7;
    _Var2 = (this->field0_0x0).__padding1_917_;
  }
  uVar10 = (uint)CONCAT62(in_register_00000082,param_2);
  if (((byte)_Var2 & 1) == 0) {
    lVar3 = (longlong)&(this->field0_0x0).__rep_ + 2;
  }
  else {
    lVar3 = *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 0x10);
  }
  lVar8 = lVar3 + uVar7 * 2;
  if (uVar6 < 4) {
    lVar11 = lVar8;
    uVar12 = uVar6;
  }
  else {
    if (uVar6 < 0x10) {
      uVar5 = 0;
    }
    else {
      uVar5 = uVar6 & 0xfffffffffffffff0;
      auVar14 = pshuflw(ZEXT416(uVar10),ZEXT416(uVar10),0);
      auVar13._0_8_ = auVar14._0_8_;
      auVar13._8_4_ = auVar14._0_4_;
      auVar13._12_4_ = auVar14._4_4_;
      uVar12 = 0;
      do {
        *(undefined1 (*) [16])(lVar3 + uVar12 * 2 + uVar7 * 2) = auVar13;
        *(undefined1 (*) [16])(lVar3 + uVar12 * 2 + uVar7 * 2 + 0x10) = auVar13;
        uVar12 = uVar12 + 0x10;
      } while (uVar5 != uVar12);
      if (uVar6 == uVar5) goto LAB_14000a3ae;
      if ((uVar6 & 0xc) == 0) {
        lVar11 = lVar8 + uVar5 * 2;
        uVar12 = (ulonglong)((uint)uVar6 & 0xf);
        goto LAB_14000a394;
      }
    }
    uVar9 = uVar6 & 0xfffffffffffffffc;
    lVar11 = lVar8 + uVar9 * 2;
    uVar12 = (ulonglong)((uint)uVar6 & 3);
    auVar14 = pshuflw(ZEXT416(uVar10),ZEXT416(uVar10),0);
    do {
      *(longlong *)(lVar8 + uVar5 * 2) = auVar14._0_8_;
      uVar5 = uVar5 + 4;
    } while (uVar9 != uVar5);
    if (uVar6 == uVar9) goto LAB_14000a3ae;
  }
LAB_14000a394:
  uVar5 = 0;
  do {
    *(wchar_t *)(lVar11 + uVar5 * 2) = param_2;
    uVar5 = uVar5 + 1;
  } while (uVar12 != uVar5);
LAB_14000a3ae:
  lVar8 = uVar7 + uVar6;
  if (((byte)(this->field0_0x0).__padding1_917_ & 1) == 0) {
    (this->field0_0x0).__padding1_917_ =
         (__compressed_pair_padding<std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::__rep,1>
          )((char)lVar8 * '\x02');
  }
  else {
    *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 8) = lVar8;
  }
  *(undefined2 *)(lVar3 + lVar8 * 2) = 0;
  return;
}

