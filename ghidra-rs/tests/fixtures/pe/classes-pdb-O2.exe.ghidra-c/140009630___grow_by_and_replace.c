
void __thiscall
std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::
__grow_by_and_replace
          (basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> *this,
          ulong64 param_1,ulong64 param_2,ulong64 param_3,ulong64 param_4,ulong64 param_5,
          ulong64 param_6,wchar_t *param_7)

{
  __compressed_pair_padding<std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::__rep,1>
  _Var1;
  uchar *puVar2;
  uchar *puVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  longlong lVar7;
  uchar *puVar8;
  
  uVar5 = param_1 + param_2;
  if (0x7ffffffffffffff5 < uVar5) {
                    /* WARNING: Subroutine does not return */
    __throw_length_error();
  }
  uVar6 = 10;
  if (((byte)(this->field0_0x0).__padding1_917_ & 1) != 0) {
    uVar6 = (*(ulonglong *)&(this->field0_0x0).__rep_ & 0xfffffffffffffffe) - 1;
  }
  uVar4 = uVar6 * 2;
  if (uVar6 * 2 < uVar5) {
    uVar4 = uVar5;
  }
  uVar5 = 0x7ffffffffffffff8;
  if (uVar6 < 0x3ffffffffffffff3) {
    uVar5 = (uVar4 & 0x7ffffffffffffffc) + 4;
  }
  uVar6 = 0xe;
  if (uVar5 != 0xc) {
    uVar6 = uVar5;
  }
  if ((longlong)uVar6 < 0) {
                    /* WARNING: Subroutine does not return */
    __throw_bad_array_new_length();
  }
  puVar3 = operator_new(uVar6 * 2);
  _Var1 = (this->field0_0x0).__padding1_917_;
  puVar2 = *(uchar **)((longlong)&(this->field0_0x0).__rep_ + 0x10);
  puVar8 = (uchar *)((longlong)&(this->field0_0x0).__rep_ + 2);
  if (((byte)_Var1 & 1) != 0) {
    puVar8 = puVar2;
  }
  if (param_4 != 0) {
    memmoveFast(puVar3,puVar8,param_4 * 2);
  }
  if (param_6 != 0) {
    memcpyFast(puVar3 + param_4 * 2,(uchar *)param_7,param_6 * 2);
  }
  lVar7 = param_3 - (param_5 + param_4);
  if (lVar7 != 0) {
    memmoveFast(puVar3 + param_6 * 2 + param_4 * 2,puVar8 + param_5 * 2 + param_4 * 2,lVar7 * 2);
  }
  lVar7 = param_6 + param_4 + lVar7;
  (puVar3 + lVar7 * 2)[0] = '\0';
  (puVar3 + lVar7 * 2)[1] = '\0';
  if (((byte)_Var1 & 1) != 0) {
    operator_delete(puVar2);
  }
  *(ulonglong *)&(this->field0_0x0).__rep_ = uVar6 | 1;
  *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 8) = lVar7;
  *(uchar **)((longlong)&(this->field0_0x0).__rep_ + 0x10) = puVar3;
  return;
}

