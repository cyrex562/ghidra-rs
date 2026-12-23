
void __thiscall
std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::
push_back(basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> *this,
         wchar_t param_1)

{
  byte bVar1;
  ulonglong uVar2;
  longlong lVar3;
  ulong64 uVar4;
  
  bVar1 = *(byte *)&(this->field0_0x0).__rep_;
  if ((bVar1 & 1) == 0) {
    uVar4 = 10;
    if (bVar1 != 0x14) {
      uVar2 = (ulonglong)(bVar1 >> 1);
      (this->field0_0x0).__padding1_917_ =
           (__compressed_pair_padding<std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::__rep,1>
            )(bVar1 + 2);
      lVar3 = (longlong)&(this->field0_0x0).__rep_ + 2;
      goto LAB_14000991a;
    }
LAB_1400098ea:
    uVar2 = uVar4;
    __grow_by(this,uVar2,1,uVar2,uVar2,0,0);
  }
  else {
    uVar2 = *(ulonglong *)((longlong)&(this->field0_0x0).__rep_ + 8);
    uVar4 = (*(ulonglong *)&(this->field0_0x0).__rep_ & 0xfffffffffffffffe) - 1;
    if (uVar2 == uVar4) goto LAB_1400098ea;
  }
  lVar3 = *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 0x10);
  *(ulonglong *)((longlong)&(this->field0_0x0).__rep_ + 8) = uVar2 + 1;
LAB_14000991a:
  *(wchar_t *)(lVar3 + uVar2 * 2) = param_1;
  *(undefined2 *)(lVar3 + uVar2 * 2 + 2) = 0;
  return;
}

