
void __thiscall
std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::__init
          (basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> *this,
          ulong64 param_1,wchar_t param_2)

{
  void *pvVar1;
  ulonglong uVar2;
  ulong64 uVar3;
  void *pvVar4;
  ulong64 uVar5;
  undefined2 in_register_00000082;
  uint uVar6;
  ulonglong uVar7;
  undefined1 auVar8 [16];
  undefined1 auVar9 [16];
  
  uVar6 = CONCAT22(in_register_00000082,param_2);
  if (0x7ffffffffffffff5 < param_1) {
                    /* WARNING: Subroutine does not return */
    __throw_length_error();
  }
  if (param_1 < 0xb) {
    (this->field0_0x0).__padding1_917_ =
         (__compressed_pair_padding<std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::__rep,1>
          )((char)param_1 * '\x02');
    pvVar1 = (void *)((longlong)&(this->field0_0x0).__rep_ + 2);
    if (param_1 == 0) goto LAB_140008e6d;
  }
  else {
    uVar7 = (param_1 & 0x7ffffffffffffffc) + 4;
    uVar2 = 0xe;
    if (uVar7 != 0xc) {
      uVar2 = uVar7;
    }
    pvVar1 = operator_new(uVar2 * 2);
    *(ulonglong *)&(this->field0_0x0).__rep_ = uVar2 | 1;
    *(ulong64 *)((longlong)&(this->field0_0x0).__rep_ + 8) = param_1;
    *(void **)((longlong)&(this->field0_0x0).__rep_ + 0x10) = pvVar1;
  }
  pvVar4 = pvVar1;
  uVar5 = param_1;
  if (3 < param_1) {
    if (param_1 < 0x10) {
      uVar2 = 0;
    }
    else {
      uVar2 = param_1 & 0x7ffffffffffffff0;
      auVar9 = pshuflw(ZEXT416(uVar6),ZEXT416(uVar6),0);
      auVar8._0_8_ = auVar9._0_8_;
      auVar8._8_4_ = auVar9._0_4_;
      auVar8._12_4_ = auVar9._4_4_;
      uVar7 = 0;
      do {
        *(undefined1 (*) [16])((longlong)pvVar1 + uVar7 * 2) = auVar8;
        *(undefined1 (*) [16])((longlong)pvVar1 + uVar7 * 2 + 0x10) = auVar8;
        uVar7 = uVar7 + 0x10;
      } while (uVar2 != uVar7);
      if (param_1 == uVar2) goto LAB_140008e6d;
      if ((param_1 & 0xc) == 0) {
        pvVar4 = (void *)((longlong)pvVar1 + uVar2 * 2);
        uVar5 = (ulong64)((uint)param_1 & 0xf);
        goto LAB_140008e53;
      }
    }
    uVar7 = param_1 & 0x7ffffffffffffffc;
    pvVar4 = (void *)((longlong)pvVar1 + uVar7 * 2);
    uVar5 = (ulong64)((uint)param_1 & 3);
    auVar9 = pshuflw(ZEXT416(uVar6),ZEXT416(uVar6),0);
    do {
      *(longlong *)((longlong)pvVar1 + uVar2 * 2) = auVar9._0_8_;
      uVar2 = uVar2 + 4;
    } while (uVar7 != uVar2);
    if (param_1 == uVar7) goto LAB_140008e6d;
  }
LAB_140008e53:
  uVar3 = 0;
  do {
    *(wchar_t *)((longlong)pvVar4 + uVar3 * 2) = param_2;
    uVar3 = uVar3 + 1;
  } while (uVar5 != uVar3);
LAB_140008e6d:
  *(undefined2 *)((longlong)pvVar1 + param_1 * 2) = 0;
  return;
}

