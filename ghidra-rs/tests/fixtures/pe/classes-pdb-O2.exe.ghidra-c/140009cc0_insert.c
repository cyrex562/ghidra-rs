
__wrap_iter<wchar_t_*> __thiscall
std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::insert
          (basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> *this,
          __wrap_iter<const_wchar_t_*> param_1,wchar_t param_2)

{
  byte bVar1;
  ulong64 uVar2;
  longlong lVar3;
  longlong lVar4;
  longlong lVar5;
  ulong64 uVar6;
  longlong lVar7;
  
  bVar1 = *(byte *)&(this->field0_0x0).__rep_;
  lVar5 = *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 0x10);
  uVar2 = 10;
  if ((bVar1 & 1) == 0) {
    uVar6 = (ulong64)(bVar1 >> 1);
  }
  else {
    uVar6 = *(ulong64 *)((longlong)&(this->field0_0x0).__rep_ + 8);
    uVar2 = (*(ulonglong *)&(this->field0_0x0).__rep_ & 0xfffffffffffffffe) - 1;
  }
  lVar7 = (longlong)&(this->field0_0x0).__rep_ + 2;
  lVar3 = lVar5;
  if ((bVar1 & 1) == 0) {
    lVar3 = lVar7;
  }
  lVar3 = (longlong)param_1.__i_ - lVar3;
  if (uVar2 == uVar6) {
    __grow_by(this,uVar6,1,uVar6,lVar3 >> 1,0,1);
    *(ulong64 *)((longlong)&(this->field0_0x0).__rep_ + 8) = uVar6 + 1;
    lVar5 = *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 0x10);
  }
  else {
    if ((*(ulonglong *)&(this->field0_0x0).__rep_ & 1) == 0) {
      lVar5 = lVar7;
    }
    lVar4 = uVar6 - (lVar3 >> 1);
    if (lVar4 != 0) {
      memmoveFast((uchar *)(lVar5 + lVar3 + 2),(uchar *)(lVar5 + lVar3),lVar4 * 2);
    }
  }
  *(wchar_t *)(lVar5 + lVar3) = param_2;
  *(undefined2 *)(lVar5 + uVar6 * 2 + 2) = 0;
  bVar1 = *(byte *)&(this->field0_0x0).__rep_;
  if ((bVar1 & 1) == 0) {
    (this->field0_0x0).__padding1_917_ =
         (__compressed_pair_padding<std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::__rep,1>
          )((char)(uVar6 + 1) * '\x02');
  }
  else {
    *(ulong64 *)((longlong)&(this->field0_0x0).__rep_ + 8) = uVar6 + 1;
  }
  if ((bVar1 & 1) != 0) {
    lVar7 = *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 0x10);
  }
  return (__wrap_iter<wchar_t_*>)(wchar_t *)(lVar7 + lVar3);
}

