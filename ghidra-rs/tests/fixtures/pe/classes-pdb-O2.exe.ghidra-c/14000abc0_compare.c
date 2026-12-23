
int __thiscall
std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::
compare(basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> *this,
       ulong64 param_1,ulong64 param_2,wchar_t *param_3)

{
  byte bVar1;
  wchar_t wVar2;
  size_t sVar3;
  ulonglong uVar4;
  size_t sVar5;
  longlong lVar6;
  
  sVar3 = wcslen(param_3);
  bVar1 = *(byte *)&(this->field0_0x0).__rep_;
  if ((bVar1 & 1) == 0) {
    uVar4 = (ulonglong)(bVar1 >> 1);
  }
  else {
    uVar4 = *(ulonglong *)((longlong)&(this->field0_0x0).__rep_ + 8);
  }
  if ((sVar3 == 0xffffffffffffffff) || (uVar4 < param_1)) {
                    /* WARNING: Subroutine does not return */
    __throw_out_of_range();
  }
  if (uVar4 - param_1 < param_2) {
    param_2 = uVar4 - param_1;
  }
  uVar4 = param_2;
  if (sVar3 < param_2) {
    uVar4 = sVar3;
  }
  if (uVar4 != 0) {
    if ((bVar1 & 1) == 0) {
      lVar6 = (longlong)&(this->field0_0x0).__rep_ + 2;
    }
    else {
      lVar6 = *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 0x10);
    }
    sVar5 = 0;
    do {
      wVar2 = *(wchar_t *)(lVar6 + sVar5 * 2 + param_1 * 2);
      if ((ushort)param_3[sVar5] < (ushort)wVar2) {
        return 1;
      }
      if ((ushort)wVar2 < (ushort)param_3[sVar5]) {
        return -1;
      }
      sVar5 = sVar5 + 1;
    } while (uVar4 != sVar5);
  }
  return (int)(char)((sVar3 < param_2) - (param_2 < sVar3));
}

