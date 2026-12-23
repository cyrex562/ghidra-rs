
basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> * __thiscall
std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::
operator=(basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> *this,
         basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> *param_1
         )

{
  byte bVar1;
  undefined8 uVar2;
  wchar_t *pwVar3;
  basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> *pbVar4;
  ulonglong uVar5;
  bool bVar6;
  
  if (this != param_1) {
    bVar1 = *(byte *)&(param_1->field0_0x0).__rep_;
    if (((byte)(this->field0_0x0).__padding1_917_ & 1) != 0) {
      bVar6 = (bVar1 & 1) != 0;
      pwVar3 = (wchar_t *)((longlong)&(param_1->field0_0x0).__rep_ + 2);
      if (bVar6) {
        pwVar3 = *(wchar_t **)((longlong)&(param_1->field0_0x0).__rep_ + 0x10);
      }
      uVar5 = (ulonglong)(bVar1 >> 1);
      if (bVar6) {
        uVar5 = *(ulong64 *)((longlong)&(param_1->field0_0x0).__rep_ + 8);
      }
      pbVar4 = __assign_no_alias<0>(this,pwVar3,uVar5);
      return pbVar4;
    }
    if ((bVar1 & 1) != 0) {
      pbVar4 = __assign_no_alias<1>
                         (this,*(wchar_t **)((longlong)&(param_1->field0_0x0).__rep_ + 0x10),
                          *(ulong64 *)((longlong)&(param_1->field0_0x0).__rep_ + 8));
      return pbVar4;
    }
    *(undefined8 *)((longlong)&(this->field0_0x0).__rep_ + 0x10) =
         *(undefined8 *)((longlong)&(param_1->field0_0x0).__rep_ + 0x10);
    uVar2 = *(undefined8 *)((longlong)&(param_1->field0_0x0).__rep_ + 8);
    *(undefined8 *)&(this->field0_0x0).__padding1_917_ =
         *(undefined8 *)&(param_1->field0_0x0).__padding1_917_;
    *(undefined8 *)((longlong)&(this->field0_0x0).__rep_ + 8) = uVar2;
  }
  return this;
}

