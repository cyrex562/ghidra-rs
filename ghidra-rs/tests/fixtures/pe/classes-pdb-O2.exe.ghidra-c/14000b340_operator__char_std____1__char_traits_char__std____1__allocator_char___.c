
basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> * __cdecl
std::__1::operator+<char,std::__1::char_traits<char>,std::__1::allocator<char>_>
          (basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>
           *__return_storage_ptr__,char *param_1,
          basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *param_2)

{
  ulonglong uVar1;
  byte bVar2;
  ulong64 uVar3;
  ulonglong uVar4;
  uchar *puVar5;
  bool bVar6;
  uchar *puVar7;
  ulonglong uVar8;
  ulong64 uVar9;
  uchar *puVar10;
  
  uVar3 = strlen(param_1);
  bVar2 = *(byte *)&(param_2->field0_0x0).__rep_;
  if ((bVar2 & 1) == 0) {
    uVar9 = (ulong64)(bVar2 >> 1);
  }
  else {
    uVar9 = *(ulong64 *)((longlong)&(param_2->field0_0x0).__rep_ + 8);
  }
  uVar1 = uVar9 + uVar3;
  if (0xfffffffffffffff6 < uVar1) {
                    /* WARNING: Subroutine does not return */
    basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::__throw_length_error
              ();
  }
  puVar7 = *(uchar **)((longlong)&(param_2->field0_0x0).__rep_ + 0x10);
  if (uVar1 < 0x17) {
    bVar6 = false;
    (__return_storage_ptr__->field0_0x0).__padding1_917_ =
         (__compressed_pair_padding<std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::__rep,1>
          )((char)uVar1 * '\x02');
    puVar5 = *(uchar **)((longlong)&(__return_storage_ptr__->field0_0x0).__rep_ + 0x10);
  }
  else {
    uVar4 = (uVar1 & 0xfffffffffffffff8) + 8;
    uVar8 = 0x1a;
    if (uVar4 != 0x18) {
      uVar8 = uVar4;
    }
    puVar5 = operator_new(uVar8);
    *(ulonglong *)&(__return_storage_ptr__->field0_0x0).__rep_ = uVar8 | 1;
    *(ulonglong *)((longlong)&(__return_storage_ptr__->field0_0x0).__rep_ + 8) = uVar1;
    *(uchar **)((longlong)&(__return_storage_ptr__->field0_0x0).__rep_ + 0x10) = puVar5;
    bVar6 = true;
  }
  if ((bVar2 & 1) == 0) {
    puVar7 = (uchar *)((longlong)&(param_2->field0_0x0).__rep_ + 1);
  }
  puVar10 = (uchar *)((longlong)&(__return_storage_ptr__->field0_0x0).__rep_ + 1);
  if (bVar6) {
    puVar10 = puVar5;
  }
  memmoveFast(puVar10,(uchar *)param_1,uVar3);
  memmoveFast(puVar10 + uVar3,puVar7,uVar9);
  (puVar10 + uVar3)[uVar9] = '\0';
  return __return_storage_ptr__;
}

