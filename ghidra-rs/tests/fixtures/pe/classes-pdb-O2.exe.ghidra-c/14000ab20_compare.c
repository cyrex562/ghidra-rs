
int __thiscall
std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::
compare(basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> *this,
       ulong64 param_1,ulong64 param_2,wchar_t *param_3,ulong64 param_4)

{
  byte bVar1;
  wchar_t wVar2;
  longlong lVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  
  bVar1 = *(byte *)&(this->field0_0x0).__rep_;
  if ((bVar1 & 1) == 0) {
    uVar5 = (ulonglong)(bVar1 >> 1);
  }
  else {
    uVar5 = *(ulonglong *)((longlong)&(this->field0_0x0).__rep_ + 8);
  }
  if ((param_4 == 0xffffffffffffffff) || (uVar5 < param_1)) {
                    /* WARNING: Subroutine does not return */
    __throw_out_of_range();
  }
  if (uVar5 - param_1 < param_2) {
    param_2 = uVar5 - param_1;
  }
  uVar5 = param_2;
  if (param_4 < param_2) {
    uVar5 = param_4;
  }
  if (uVar5 != 0) {
    if ((bVar1 & 1) == 0) {
      lVar3 = (longlong)&(this->field0_0x0).__rep_ + 2;
    }
    else {
      lVar3 = *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 0x10);
    }
    uVar4 = 0;
    do {
      wVar2 = *(wchar_t *)(lVar3 + uVar4 * 2 + param_1 * 2);
      if ((ushort)param_3[uVar4] < (ushort)wVar2) {
        return 1;
      }
      if ((ushort)wVar2 < (ushort)param_3[uVar4]) {
        return -1;
      }
      uVar4 = uVar4 + 1;
    } while (uVar5 != uVar4);
  }
  return (int)(char)((param_4 < param_2) - (param_2 < param_4));
}

