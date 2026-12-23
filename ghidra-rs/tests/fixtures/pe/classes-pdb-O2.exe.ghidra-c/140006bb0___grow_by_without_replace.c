
void __thiscall
std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::
__grow_by_without_replace
          (basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *this,
          ulong64 param_1,ulong64 param_2,ulong64 param_3,ulong64 param_4,ulong64 param_5,
          ulong64 param_6)

{
  __compressed_pair_padding<std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::__rep,1>
  _Var1;
  uchar *puVar2;
  ulonglong uVar3;
  uchar *puVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  ulong64 uVar7;
  uchar *puVar8;
  
  uVar6 = param_1 + param_2;
  if (0xfffffffffffffff6 < uVar6) {
                    /* WARNING: Subroutine does not return */
    __throw_length_error();
  }
  uVar5 = 0x16;
  if (((byte)(this->field0_0x0).__padding1_917_ & 1) != 0) {
    uVar5 = (*(ulonglong *)&(this->field0_0x0).__rep_ & 0xfffffffffffffffe) - 1;
  }
  uVar3 = uVar5 * 2;
  if (uVar5 * 2 < uVar6) {
    uVar3 = uVar6;
  }
  uVar6 = 0xfffffffffffffff8;
  if (uVar5 < 0x7ffffffffffffff4) {
    uVar6 = (uVar3 & 0xfffffffffffffff8) + 8;
  }
  uVar5 = 0x1a;
  if (uVar6 != 0x18) {
    uVar5 = uVar6;
  }
  puVar4 = operator_new(uVar5);
  _Var1 = (this->field0_0x0).__padding1_917_;
  puVar2 = *(uchar **)((longlong)&(this->field0_0x0).__rep_ + 0x10);
  puVar8 = (uchar *)((longlong)&(this->field0_0x0).__rep_ + 1);
  if (((byte)_Var1 & 1) != 0) {
    puVar8 = puVar2;
  }
  if (param_4 != 0) {
    memmoveFast(puVar4,puVar8,param_4);
  }
  uVar7 = param_3 - (param_5 + param_4);
  if (uVar7 != 0) {
    memmoveFast(puVar4 + param_6 + param_4,puVar8 + param_5 + param_4,uVar7);
  }
  if (((byte)_Var1 & 1) != 0) {
    operator_delete(puVar2);
  }
  *(ulonglong *)&(this->field0_0x0).__rep_ = uVar5 | 1;
  *(uchar **)((longlong)&(this->field0_0x0).__rep_ + 0x10) = puVar4;
  *(ulong64 *)((longlong)&(this->field0_0x0).__rep_ + 8) = (param_3 - param_5) + param_6;
  return;
}

