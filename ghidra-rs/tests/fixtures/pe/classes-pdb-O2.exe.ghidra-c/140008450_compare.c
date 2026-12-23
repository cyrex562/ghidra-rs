
int __thiscall
std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::compare
          (basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *this,
          ulong64 param_1,ulong64 param_2,char *param_3)

{
  byte bVar1;
  int iVar2;
  ulong64 uVar3;
  longlong lVar4;
  ulonglong uVar5;
  
  uVar3 = strlen(param_3);
  bVar1 = *(byte *)&(this->field0_0x0).__rep_;
  if ((bVar1 & 1) == 0) {
    uVar5 = (ulonglong)(bVar1 >> 1);
  }
  else {
    uVar5 = *(ulonglong *)((longlong)&(this->field0_0x0).__rep_ + 8);
  }
  if ((uVar3 == 0xffffffffffffffff) || (uVar5 < param_1)) {
                    /* WARNING: Subroutine does not return */
    __throw_out_of_range();
  }
  if (uVar5 - param_1 < param_2) {
    param_2 = uVar5 - param_1;
  }
  if ((bVar1 & 1) == 0) {
    lVar4 = (longlong)&(this->field0_0x0).__rep_ + 1;
  }
  else {
    lVar4 = *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 0x10);
  }
  uVar5 = param_2;
  if (uVar3 < param_2) {
    uVar5 = uVar3;
  }
  iVar2 = memcmp((uchar *)(lVar4 + param_1),(uchar *)param_3,uVar5);
  if (iVar2 == 0) {
    iVar2 = (int)(char)((uVar3 < param_2) - (param_2 < uVar3));
  }
  return iVar2;
}

