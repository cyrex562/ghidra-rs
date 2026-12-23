
basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> * __thiscall
std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::
replace(basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> *this,
       ulong64 param_1,ulong64 param_2,wchar_t *param_3,ulong64 param_4)

{
  uchar *puVar1;
  byte bVar2;
  uchar *puVar3;
  ulonglong uVar4;
  ulong64 uVar5;
  ulonglong uVar6;
  ulong64 uVar7;
  longlong lVar8;
  ulonglong uVar9;
  longlong lVar10;
  wchar_t *local_48;
  
  bVar2 = *(byte *)&(this->field0_0x0).__rep_;
  if ((bVar2 & 1) == 0) {
    uVar6 = (ulonglong)(bVar2 >> 1);
  }
  else {
    uVar6 = *(ulonglong *)((longlong)&(this->field0_0x0).__rep_ + 8);
  }
  uVar4 = uVar6 - param_1;
  if (uVar6 < param_1) {
                    /* WARNING: Subroutine does not return */
    __throw_out_of_range();
  }
  uVar9 = param_2;
  if (uVar4 < param_2) {
    uVar9 = uVar4;
  }
  uVar5 = 10;
  if ((bVar2 & 1) != 0) {
    uVar5 = (*(ulonglong *)&(this->field0_0x0).__rep_ & 0xfffffffffffffffe) - 1;
  }
  if ((uVar9 - uVar6) + uVar5 < param_4) {
    __grow_by_and_replace
              (this,uVar5,((uVar6 + param_4) - uVar9) - uVar5,uVar6,param_1,uVar9,param_4,param_3);
    return this;
  }
  if ((*(ulonglong *)&(this->field0_0x0).__rep_ & 1) == 0) {
    lVar8 = (longlong)&(this->field0_0x0).__rep_ + 2;
    if (param_4 != uVar9) goto LAB_140009ec6;
LAB_140009f02:
    uVar9 = param_4;
  }
  else {
    lVar8 = *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 0x10);
    if (param_4 == uVar9) goto LAB_140009f02;
LAB_140009ec6:
    if (param_2 < uVar4) {
      uVar5 = uVar4 - uVar9;
      puVar1 = (uchar *)(lVar8 + param_1 * 2);
      uVar7 = param_4 - uVar9;
      if (param_4 < uVar9) {
        memmoveFast(puVar1,(uchar *)param_3,param_4 * 2);
        puVar3 = puVar1 + param_4 * 2;
        param_3 = (wchar_t *)(puVar1 + uVar9 * 2);
        goto LAB_140009f10;
      }
      if (param_3 < (wchar_t *)(lVar8 + uVar6 * 2) && puVar1 + 2 <= param_3) {
        if (puVar1 + uVar9 * 2 <= param_3) {
          param_3 = param_3 + uVar7;
          goto LAB_140009fa2;
        }
        memmoveFast(puVar1,(uchar *)param_3,uVar9 * 2);
        param_1 = param_1 + uVar9;
        local_48 = param_3 + param_4;
        uVar9 = 0;
        param_4 = uVar7;
      }
      else {
LAB_140009fa2:
        local_48 = param_3;
      }
      memmoveFast((uchar *)(lVar8 + param_4 * 2 + param_1 * 2),
                  (uchar *)(lVar8 + uVar9 * 2 + param_1 * 2),uVar5 * 2);
      param_3 = local_48;
    }
  }
  puVar3 = (uchar *)(lVar8 + param_1 * 2);
  uVar5 = param_4;
LAB_140009f10:
  memmoveFast(puVar3,(uchar *)param_3,uVar5 * 2);
  lVar10 = (param_4 - uVar9) + uVar6;
  if (((byte)(this->field0_0x0).__padding1_917_ & 1) == 0) {
    (this->field0_0x0).__padding1_917_ =
         (__compressed_pair_padding<std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::__rep,1>
          )((char)lVar10 * '\x02');
  }
  else {
    *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 8) = lVar10;
  }
  *(undefined2 *)(lVar8 + lVar10 * 2) = 0;
  return this;
}

