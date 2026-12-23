
void __thiscall
std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::
__grow_by(basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> *this,
         ulong64 param_1,ulong64 param_2,ulong64 param_3,ulong64 param_4,ulong64 param_5,
         ulong64 param_6)

{
  __compressed_pair_padding<std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::__rep,1>
  _Var1;
  uchar *puVar2;
  uchar *puVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  longlong lVar6;
  ulonglong uVar7;
  uchar *puVar8;
  
  uVar5 = param_1 + param_2;
  if (0x7ffffffffffffff5 < uVar5) {
                    /* WARNING: Subroutine does not return */
    __throw_length_error();
  }
  uVar7 = 10;
  if (((byte)(this->field0_0x0).__padding1_917_ & 1) != 0) {
    uVar7 = (*(ulonglong *)&(this->field0_0x0).__rep_ & 0xfffffffffffffffe) - 1;
  }
  uVar4 = uVar7 * 2;
  if (uVar7 * 2 < uVar5) {
    uVar4 = uVar5;
  }
  uVar5 = 0x7ffffffffffffff8;
  if (uVar7 < 0x3ffffffffffffff3) {
    uVar5 = (uVar4 & 0x7ffffffffffffffc) + 4;
  }
  uVar7 = 0xe;
  if (uVar5 != 0xc) {
    uVar7 = uVar5;
  }
  if ((longlong)uVar7 < 0) {
                    /* WARNING: Subroutine does not return */
    __throw_bad_array_new_length();
  }
  puVar3 = operator_new(uVar7 * 2);
  _Var1 = (this->field0_0x0).__padding1_917_;
  puVar2 = *(uchar **)((longlong)&(this->field0_0x0).__rep_ + 0x10);
  puVar8 = (uchar *)((longlong)&(this->field0_0x0).__rep_ + 2);
  if (((byte)_Var1 & 1) != 0) {
    puVar8 = puVar2;
  }
  if (param_4 != 0) {
    memmoveFast(puVar3,puVar8,param_4 * 2);
  }
  lVar6 = param_3 - (param_5 + param_4);
  if (lVar6 != 0) {
    memmoveFast(puVar3 + param_6 * 2 + param_4 * 2,puVar8 + param_5 * 2 + param_4 * 2,lVar6 * 2);
  }
  if (((byte)_Var1 & 1) != 0) {
    operator_delete(puVar2);
  }
  *(ulonglong *)&(this->field0_0x0).__rep_ = uVar7 | 1;
  *(undefined8 *)((longlong)&(this->field0_0x0).__rep_ + 8) = 0xffffffffffffffff;
  *(uchar **)((longlong)&(this->field0_0x0).__rep_ + 0x10) = puVar3;
  return;
}

