
int __thiscall
std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::compare
          (basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *this,
          char *param_1)

{
  int iVar1;
  ulong64 uVar2;
  uchar *puVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  
  uVar2 = strlen(param_1);
  if (uVar2 == 0xffffffffffffffff) {
                    /* WARNING: Subroutine does not return */
    __throw_out_of_range();
  }
  if (((byte)(this->field0_0x0).__padding1_917_ & 1) == 0) {
    uVar5 = (ulonglong)((byte)(this->field0_0x0).__padding1_917_ >> 1);
    puVar3 = (uchar *)((longlong)&(this->field0_0x0).__rep_ + 1);
  }
  else {
    uVar5 = *(ulonglong *)((longlong)&(this->field0_0x0).__rep_ + 8);
    puVar3 = *(uchar **)((longlong)&(this->field0_0x0).__rep_ + 0x10);
  }
  uVar4 = uVar5;
  if (uVar2 < uVar5) {
    uVar4 = uVar2;
  }
  iVar1 = memcmp(puVar3,(uchar *)param_1,uVar4);
  if (iVar1 == 0) {
    iVar1 = (int)(char)((uVar2 < uVar5) - (uVar5 < uVar2));
  }
  return iVar1;
}

