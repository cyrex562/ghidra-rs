
void __thiscall
std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::
basic_string(basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>
             *this,basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>
                   *param_1,ulong64 param_2,ulong64 param_3,allocator<wchar_t> *param_4)

{
  byte bVar1;
  ulonglong uVar2;
  uchar *puVar3;
  ulonglong uVar4;
  longlong lVar5;
  
  bVar1 = *(byte *)&(param_1->field0_0x0).__rep_;
  if ((bVar1 & 1) == 0) {
    uVar4 = (ulonglong)(bVar1 >> 1);
  }
  else {
    uVar4 = *(ulonglong *)((longlong)&(param_1->field0_0x0).__rep_ + 8);
  }
  if (uVar4 < param_2) {
                    /* WARNING: Subroutine does not return */
    __throw_out_of_range();
  }
  if (uVar4 - param_2 < param_3) {
    param_3 = uVar4 - param_2;
  }
  if (0x7ffffffffffffff5 < param_3) {
                    /* WARNING: Subroutine does not return */
    __throw_length_error();
  }
  lVar5 = *(longlong *)((longlong)&(param_1->field0_0x0).__rep_ + 0x10);
  if (param_3 < 0xb) {
    (this->field0_0x0).__padding1_917_ =
         (__compressed_pair_padding<std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::__rep,1>
          )((char)param_3 * '\x02');
    puVar3 = (uchar *)((longlong)&(this->field0_0x0).__rep_ + 2);
  }
  else {
    uVar2 = (param_3 & 0x7ffffffffffffffc) + 4;
    uVar4 = 0xe;
    if (uVar2 != 0xc) {
      uVar4 = uVar2;
    }
    puVar3 = operator_new(uVar4 * 2);
    *(ulonglong *)&(this->field0_0x0).__rep_ = uVar4 | 1;
    *(ulong64 *)((longlong)&(this->field0_0x0).__rep_ + 8) = param_3;
    *(uchar **)((longlong)&(this->field0_0x0).__rep_ + 0x10) = puVar3;
  }
  if ((bVar1 & 1) == 0) {
    lVar5 = (longlong)&(param_1->field0_0x0).__rep_ + 2;
  }
  memmoveFast(puVar3,(uchar *)(lVar5 + param_2 * 2),param_3 * 2);
  (puVar3 + param_3 * 2)[0] = '\0';
  (puVar3 + param_3 * 2)[1] = '\0';
  return;
}

