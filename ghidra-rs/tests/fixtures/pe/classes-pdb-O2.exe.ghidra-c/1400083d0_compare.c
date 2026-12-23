
int __thiscall
std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::compare
          (basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *this,
          ulong64 param_1,ulong64 param_2,char *param_3,ulong64 param_4)

{
  byte bVar1;
  int iVar2;
  longlong lVar3;
  ulonglong uVar4;
  
  bVar1 = *(byte *)&(this->field0_0x0).__rep_;
  if ((bVar1 & 1) == 0) {
    uVar4 = (ulonglong)(bVar1 >> 1);
  }
  else {
    uVar4 = *(ulonglong *)((longlong)&(this->field0_0x0).__rep_ + 8);
  }
  if ((param_4 == 0xffffffffffffffff) || (uVar4 < param_1)) {
                    /* WARNING: Subroutine does not return */
    __throw_out_of_range();
  }
  if (uVar4 - param_1 < param_2) {
    param_2 = uVar4 - param_1;
  }
  if ((bVar1 & 1) == 0) {
    lVar3 = (longlong)&(this->field0_0x0).__rep_ + 1;
  }
  else {
    lVar3 = *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 0x10);
  }
  uVar4 = param_2;
  if (param_4 < param_2) {
    uVar4 = param_4;
  }
  iVar2 = memcmp((uchar *)(lVar3 + param_1),(uchar *)param_3,uVar4);
  if (iVar2 == 0) {
    iVar2 = (int)(char)((param_4 < param_2) - (param_2 < param_4));
  }
  return iVar2;
}

