
basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> * __thiscall
std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::
replace(basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> *this,
       ulong64 param_1,ulong64 param_2,ulong64 param_3,wchar_t param_4)

{
  byte bVar1;
  uint uVar2;
  ulonglong uVar3;
  ulong64 uVar4;
  ulong64 uVar5;
  ulonglong uVar6;
  longlong lVar7;
  longlong lVar8;
  ulonglong uVar9;
  longlong lVar10;
  ulong64 uVar11;
  undefined1 auVar12 [16];
  undefined1 auVar13 [16];
  
  bVar1 = *(byte *)&(this->field0_0x0).__rep_;
  if ((bVar1 & 1) == 0) {
    uVar6 = (ulonglong)(bVar1 >> 1);
  }
  else {
    uVar6 = *(ulonglong *)((longlong)&(this->field0_0x0).__rep_ + 8);
  }
  uVar3 = uVar6 - param_1;
  if (uVar6 < param_1) {
                    /* WARNING: Subroutine does not return */
    __throw_out_of_range();
  }
  uVar11 = param_2;
  if (uVar3 < param_2) {
    uVar11 = uVar3;
  }
  uVar5 = 10;
  if ((bVar1 & 1) != 0) {
    uVar5 = (*(ulonglong *)&(this->field0_0x0).__rep_ & 0xfffffffffffffffe) - 1;
  }
  if ((uVar11 - uVar6) + uVar5 < param_3) {
    __grow_by(this,uVar5,((uVar6 + param_3) - uVar11) - uVar5,uVar6,param_1,uVar11,param_3);
    *(ulonglong *)((longlong)&(this->field0_0x0).__rep_ + 8) = (uVar6 + param_3) - uVar11;
    lVar10 = *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 0x10);
  }
  else {
    if ((*(ulonglong *)&(this->field0_0x0).__rep_ & 1) == 0) {
      lVar10 = (longlong)&(this->field0_0x0).__rep_ + 2;
    }
    else {
      lVar10 = *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 0x10);
    }
    if (param_2 < uVar3 && param_3 != uVar11) {
      memmoveFast((uchar *)(lVar10 + param_3 * 2 + param_1 * 2),
                  (uchar *)(lVar10 + uVar11 * 2 + param_1 * 2),(uVar3 - uVar11) * 2);
    }
    if (param_3 == 0) goto LAB_14000a17e;
  }
  lVar7 = lVar10 + param_1 * 2;
  if (param_3 < 4) {
    lVar8 = lVar7;
    uVar5 = param_3;
  }
  else {
    uVar2 = (uint)(ushort)param_4;
    if (param_3 < 0x10) {
      uVar3 = 0;
    }
    else {
      uVar3 = param_3 & 0xfffffffffffffff0;
      auVar13 = pshuflw(ZEXT416(uVar2),ZEXT416(uVar2),0);
      auVar12._0_8_ = auVar13._0_8_;
      auVar12._8_4_ = auVar13._0_4_;
      auVar12._12_4_ = auVar13._4_4_;
      uVar9 = 0;
      do {
        *(undefined1 (*) [16])(lVar10 + uVar9 * 2 + param_1 * 2) = auVar12;
        *(undefined1 (*) [16])(lVar10 + uVar9 * 2 + param_1 * 2 + 0x10) = auVar12;
        uVar9 = uVar9 + 0x10;
      } while (uVar3 != uVar9);
      if (param_3 == uVar3) goto LAB_14000a17e;
      if ((param_3 & 0xc) == 0) {
        lVar8 = lVar7 + uVar3 * 2;
        uVar5 = (ulong64)((uint)param_3 & 0xf);
        goto LAB_14000a163;
      }
    }
    uVar9 = param_3 & 0xfffffffffffffffc;
    lVar8 = lVar7 + uVar9 * 2;
    uVar5 = (ulong64)((uint)param_3 & 3);
    auVar13 = pshuflw(ZEXT416(uVar2),ZEXT416(uVar2),0);
    do {
      *(longlong *)(lVar7 + uVar3 * 2) = auVar13._0_8_;
      uVar3 = uVar3 + 4;
    } while (uVar9 != uVar3);
    if (param_3 == uVar9) goto LAB_14000a17e;
  }
LAB_14000a163:
  uVar4 = 0;
  do {
    *(wchar_t *)(lVar8 + uVar4 * 2) = param_4;
    uVar4 = uVar4 + 1;
  } while (uVar5 != uVar4);
LAB_14000a17e:
  lVar7 = (param_3 - uVar11) + uVar6;
  if (((byte)(this->field0_0x0).__padding1_917_ & 1) == 0) {
    (this->field0_0x0).__padding1_917_ =
         (__compressed_pair_padding<std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::__rep,1>
          )((char)lVar7 * '\x02');
  }
  else {
    *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 8) = lVar7;
  }
  *(undefined2 *)(lVar10 + lVar7 * 2) = 0;
  return this;
}

