
basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> * __thiscall
std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::insert
          (basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *this,
          ulong64 param_1,
          basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *param_2,
          ulong64 param_3,ulong64 param_4)

{
  byte bVar1;
  basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *pbVar2;
  longlong lVar3;
  ulonglong uVar4;
  
  bVar1 = *(byte *)&(param_2->field0_0x0).__rep_;
  if ((bVar1 & 1) == 0) {
    uVar4 = (ulonglong)(bVar1 >> 1);
  }
  else {
    uVar4 = *(ulonglong *)((longlong)&(param_2->field0_0x0).__rep_ + 8);
  }
  if (uVar4 < param_3) {
                    /* WARNING: Subroutine does not return */
    __throw_out_of_range();
  }
  if ((bVar1 & 1) == 0) {
    lVar3 = (longlong)&(param_2->field0_0x0).__rep_ + 1;
  }
  else {
    lVar3 = *(longlong *)((longlong)&(param_2->field0_0x0).__rep_ + 0x10);
  }
  if (uVar4 - param_3 < param_4) {
    param_4 = uVar4 - param_3;
  }
  pbVar2 = insert(this,param_1,(char *)(lVar3 + param_3),param_4);
  return pbVar2;
}

