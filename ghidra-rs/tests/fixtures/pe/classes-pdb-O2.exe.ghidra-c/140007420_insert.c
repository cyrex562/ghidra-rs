
basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> * __thiscall
std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::insert
          (basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *this,
          ulong64 param_1,char *param_2,ulong64 param_3)

{
  uchar *puVar1;
  byte bVar2;
  ulong64 uVar3;
  longlong lVar4;
  ulonglong uVar5;
  longlong lVar6;
  
  bVar2 = *(byte *)&(this->field0_0x0).__rep_;
  if ((bVar2 & 1) == 0) {
    uVar5 = (ulonglong)(bVar2 >> 1);
  }
  else {
    uVar5 = *(ulonglong *)((longlong)&(this->field0_0x0).__rep_ + 8);
  }
  if (uVar5 < param_1) {
                    /* WARNING: Subroutine does not return */
    __throw_out_of_range();
  }
  uVar3 = 0x16;
  if ((bVar2 & 1) != 0) {
    uVar3 = (*(ulonglong *)&(this->field0_0x0).__rep_ & 0xfffffffffffffffe) - 1;
  }
  if (uVar3 - uVar5 < param_3) {
    __grow_by_and_replace(this,uVar3,(uVar5 + param_3) - uVar3,uVar5,param_1,0,param_3,param_2);
  }
  else if (param_3 != 0) {
    if ((*(ulonglong *)&(this->field0_0x0).__rep_ & 1) == 0) {
      lVar4 = (longlong)&(this->field0_0x0).__rep_ + 1;
    }
    else {
      lVar4 = *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 0x10);
    }
    if (uVar5 - param_1 != 0) {
      puVar1 = (uchar *)(lVar4 + param_1);
      uVar3 = 0;
      if (param_2 < (char *)(lVar4 + uVar5)) {
        uVar3 = param_3;
      }
      if (param_2 < puVar1) {
        uVar3 = 0;
      }
      param_2 = param_2 + uVar3;
      memmoveFast(puVar1 + param_3,puVar1,uVar5 - param_1);
    }
    memmoveFast((uchar *)(lVar4 + param_1),(uchar *)param_2,param_3);
    lVar6 = uVar5 + param_3;
    if (((byte)(this->field0_0x0).__padding1_917_ & 1) == 0) {
      (this->field0_0x0).__padding1_917_ =
           (__compressed_pair_padding<std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::__rep,1>
            )((char)lVar6 * '\x02');
    }
    else {
      *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 8) = lVar6;
    }
    *(undefined1 *)(lVar4 + lVar6) = 0;
  }
  return this;
}

