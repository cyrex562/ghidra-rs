
basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> * __thiscall
std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::replace
          (basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *this,
          ulong64 param_1,ulong64 param_2,ulong64 param_3,char param_4)

{
  byte bVar1;
  ulonglong uVar2;
  ulong64 uVar3;
  ulonglong uVar4;
  longlong lVar5;
  longlong lVar6;
  ulong64 uVar7;
  
  bVar1 = *(byte *)&(this->field0_0x0).__rep_;
  if ((bVar1 & 1) == 0) {
    uVar4 = (ulonglong)(bVar1 >> 1);
  }
  else {
    uVar4 = *(ulonglong *)((longlong)&(this->field0_0x0).__rep_ + 8);
  }
  uVar2 = uVar4 - param_1;
  if (uVar4 < param_1) {
                    /* WARNING: Subroutine does not return */
    __throw_out_of_range();
  }
  uVar7 = param_2;
  if (uVar2 < param_2) {
    uVar7 = uVar2;
  }
  uVar3 = 0x16;
  if ((bVar1 & 1) != 0) {
    uVar3 = (*(ulonglong *)&(this->field0_0x0).__rep_ & 0xfffffffffffffffe) - 1;
  }
  if ((uVar7 - uVar4) + uVar3 < param_3) {
    __grow_by_without_replace
              (this,uVar3,((uVar4 + param_3) - uVar7) - uVar3,uVar4,param_1,uVar7,param_3);
    lVar6 = *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 0x10);
  }
  else {
    if ((*(ulonglong *)&(this->field0_0x0).__rep_ & 1) == 0) {
      lVar6 = (longlong)&(this->field0_0x0).__rep_ + 1;
    }
    else {
      lVar6 = *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 0x10);
    }
    if (param_2 < uVar2 && param_3 != uVar7) {
      memmoveFast((uchar *)(lVar6 + param_3 + param_1),(uchar *)(lVar6 + uVar7 + param_1),
                  uVar2 - uVar7);
    }
    if (param_3 == 0) goto LAB_140007c03;
  }
  fastMemset((uchar *)(lVar6 + param_1),(uint)(byte)param_4,param_3);
LAB_140007c03:
  lVar5 = (param_3 - uVar7) + uVar4;
  if (((byte)(this->field0_0x0).__padding1_917_ & 1) == 0) {
    (this->field0_0x0).__padding1_917_ =
         (__compressed_pair_padding<std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::__rep,1>
          )((char)lVar5 * '\x02');
  }
  else {
    *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 8) = lVar5;
  }
  *(undefined1 *)(lVar6 + lVar5) = 0;
  return this;
}

