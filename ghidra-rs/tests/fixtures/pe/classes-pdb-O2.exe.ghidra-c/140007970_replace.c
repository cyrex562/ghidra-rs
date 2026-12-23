
basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> * __thiscall
std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::replace
          (basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *this,
          ulong64 param_1,ulong64 param_2,char *param_3,ulong64 param_4)

{
  uchar *puVar1;
  byte bVar2;
  uchar *puVar3;
  ulonglong uVar4;
  longlong lVar5;
  ulong64 uVar6;
  longlong lVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  ulong64 uVar10;
  uchar *local_48;
  
  bVar2 = *(byte *)&(this->field0_0x0).__rep_;
  if ((bVar2 & 1) == 0) {
    uVar4 = (ulonglong)(bVar2 >> 1);
  }
  else {
    uVar4 = *(ulonglong *)((longlong)&(this->field0_0x0).__rep_ + 8);
  }
  uVar9 = uVar4 - param_1;
  if (uVar4 < param_1) {
                    /* WARNING: Subroutine does not return */
    __throw_out_of_range();
  }
  uVar8 = param_2;
  if (uVar9 < param_2) {
    uVar8 = uVar9;
  }
  uVar10 = 0x16;
  if ((bVar2 & 1) != 0) {
    uVar10 = (*(ulonglong *)&(this->field0_0x0).__rep_ & 0xfffffffffffffffe) - 1;
  }
  if ((uVar8 - uVar4) + uVar10 < param_4) {
    __grow_by_and_replace
              (this,uVar10,((uVar4 + param_4) - uVar8) - uVar10,uVar4,param_1,uVar8,param_4,param_3)
    ;
    return this;
  }
  if ((*(ulonglong *)&(this->field0_0x0).__rep_ & 1) == 0) {
    lVar7 = (longlong)&(this->field0_0x0).__rep_ + 1;
    if (param_4 != uVar8) goto LAB_140007a16;
LAB_140007a50:
    uVar8 = param_4;
  }
  else {
    lVar7 = *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 0x10);
    if (param_4 == uVar8) goto LAB_140007a50;
LAB_140007a16:
    if (param_2 < uVar9) {
      uVar10 = uVar9 - uVar8;
      puVar1 = (uchar *)(lVar7 + param_1);
      uVar6 = param_4 - uVar8;
      if (param_4 < uVar8) {
        memmoveFast(puVar1,(uchar *)param_3,param_4);
        puVar3 = puVar1 + param_4;
        param_3 = (char *)(puVar1 + uVar8);
        goto LAB_140007a5f;
      }
      if (param_3 < (char *)(lVar7 + uVar4) && puVar1 + 1 <= param_3) {
        if (puVar1 + uVar8 <= param_3) {
          param_3 = param_3 + uVar6;
          goto LAB_140007ae9;
        }
        memmoveFast(puVar1,(uchar *)param_3,uVar8);
        param_1 = param_1 + uVar8;
        local_48 = (uchar *)(param_3 + param_4);
        uVar8 = 0;
        param_4 = uVar6;
      }
      else {
LAB_140007ae9:
        local_48 = (uchar *)param_3;
      }
      memmoveFast((uchar *)(lVar7 + param_4 + param_1),(uchar *)(lVar7 + uVar8 + param_1),uVar10);
      param_3 = (char *)local_48;
    }
  }
  puVar3 = (uchar *)(lVar7 + param_1);
  uVar10 = param_4;
LAB_140007a5f:
  memmoveFast(puVar3,(uchar *)param_3,uVar10);
  lVar5 = (param_4 - uVar8) + uVar4;
  if (((byte)(this->field0_0x0).__padding1_917_ & 1) == 0) {
    (this->field0_0x0).__padding1_917_ =
         (__compressed_pair_padding<std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::__rep,1>
          )((char)lVar5 * '\x02');
  }
  else {
    *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 8) = lVar5;
  }
  *(undefined1 *)(lVar7 + lVar5) = 0;
  return this;
}

