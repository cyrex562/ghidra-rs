
void __thiscall
std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::
reserve(basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> *this,
       ulong64 param_1)

{
  byte bVar1;
  uchar *puVar2;
  uchar *puVar3;
  ulonglong uVar4;
  uchar *puVar5;
  ulonglong uVar6;
  bool bVar7;
  
  if (0x7ffffffffffffff5 < param_1) {
                    /* WARNING: Subroutine does not return */
    __throw_length_error();
  }
  uVar6 = 10;
  if (((byte)(this->field0_0x0).__padding1_917_ & 1) != 0) {
    uVar6 = (*(ulonglong *)&(this->field0_0x0).__rep_ & 0xfffffffffffffffe) - 1;
  }
  if (uVar6 < param_1) {
    uVar4 = (param_1 & 0x7ffffffffffffffc) + 4;
    uVar6 = 0xe;
    if (uVar4 != 0xc) {
      uVar6 = uVar4;
    }
    puVar3 = operator_new(uVar6 * 2);
    bVar1 = *(byte *)&(this->field0_0x0).__rep_;
    bVar7 = (bVar1 & 1) != 0;
    uVar4 = (ulonglong)(bVar1 >> 1);
    if (bVar7) {
      uVar4 = *(ulonglong *)((longlong)&(this->field0_0x0).__rep_ + 8);
    }
    puVar2 = *(uchar **)((longlong)&(this->field0_0x0).__rep_ + 0x10);
    puVar5 = (uchar *)((longlong)&(this->field0_0x0).__rep_ + 2);
    if (bVar7) {
      puVar5 = puVar2;
    }
    memmoveFast(puVar3,puVar5,uVar4 * 2 + 2);
    if ((bVar1 & 1) != 0) {
      operator_delete(puVar2);
    }
    *(ulonglong *)&(this->field0_0x0).__rep_ = uVar6 | 1;
    *(ulonglong *)((longlong)&(this->field0_0x0).__rep_ + 8) = uVar4;
    *(uchar **)((longlong)&(this->field0_0x0).__rep_ + 0x10) = puVar3;
  }
  return;
}

