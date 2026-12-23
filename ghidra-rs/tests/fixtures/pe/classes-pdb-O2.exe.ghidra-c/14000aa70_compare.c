
int __thiscall
std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::
compare(basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> *this,
       wchar_t *param_1)

{
  byte bVar1;
  wchar_t wVar2;
  size_t sVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  longlong lVar6;
  size_t sVar7;
  
  sVar3 = wcslen(param_1);
  bVar1 = *(byte *)&(this->field0_0x0).__rep_;
  if ((bVar1 & 1) == 0) {
    uVar4 = (ulonglong)(bVar1 >> 1);
  }
  else {
    uVar4 = *(ulonglong *)((longlong)&(this->field0_0x0).__rep_ + 8);
  }
  if (sVar3 == 0xffffffffffffffff) {
                    /* WARNING: Subroutine does not return */
    __throw_out_of_range();
  }
  uVar5 = uVar4;
  if (sVar3 < uVar4) {
    uVar5 = sVar3;
  }
  if (uVar5 != 0) {
    if ((bVar1 & 1) == 0) {
      lVar6 = (longlong)&(this->field0_0x0).__rep_ + 2;
    }
    else {
      lVar6 = *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 0x10);
    }
    sVar7 = 0;
    do {
      wVar2 = *(wchar_t *)(lVar6 + sVar7 * 2);
      if ((ushort)param_1[sVar7] < (ushort)wVar2) {
        return 1;
      }
      if ((ushort)wVar2 < (ushort)param_1[sVar7]) {
        return -1;
      }
      sVar7 = sVar7 + 1;
    } while (uVar5 != sVar7);
  }
  return (int)(char)((sVar3 < uVar4) - (uVar4 < sVar3));
}

