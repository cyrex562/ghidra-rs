
void __thiscall
std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::reserve
          (basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *this,
          ulong64 param_1)

{
  byte bVar1;
  uchar *puVar2;
  uchar *puVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  uchar *puVar6;
  bool bVar7;
  
  if (0xfffffffffffffff6 < param_1) {
                    /* WARNING: Subroutine does not return */
    __throw_length_error();
  }
  uVar4 = 0x16;
  if (((byte)(this->field0_0x0).__padding1_917_ & 1) != 0) {
    uVar4 = (*(ulonglong *)&(this->field0_0x0).__rep_ & 0xfffffffffffffffe) - 1;
  }
  if (uVar4 < param_1) {
    uVar5 = (param_1 & 0xfffffffffffffff8) + 8;
    uVar4 = 0x1a;
    if (uVar5 != 0x18) {
      uVar4 = uVar5;
    }
    puVar3 = operator_new(uVar4);
    bVar1 = *(byte *)&(this->field0_0x0).__rep_;
    bVar7 = (bVar1 & 1) != 0;
    uVar5 = (ulonglong)(bVar1 >> 1);
    if (bVar7) {
      uVar5 = *(ulonglong *)((longlong)&(this->field0_0x0).__rep_ + 8);
    }
    puVar2 = *(uchar **)((longlong)&(this->field0_0x0).__rep_ + 0x10);
    puVar6 = (uchar *)((longlong)&(this->field0_0x0).__rep_ + 1);
    if (bVar7) {
      puVar6 = puVar2;
    }
    memmoveFast(puVar3,puVar6,uVar5 + 1);
    if ((bVar1 & 1) != 0) {
      operator_delete(puVar2);
    }
    *(ulonglong *)&(this->field0_0x0).__rep_ = uVar4 | 1;
    *(ulonglong *)((longlong)&(this->field0_0x0).__rep_ + 8) = uVar5;
    *(uchar **)((longlong)&(this->field0_0x0).__rep_ + 0x10) = puVar3;
  }
  return;
}

