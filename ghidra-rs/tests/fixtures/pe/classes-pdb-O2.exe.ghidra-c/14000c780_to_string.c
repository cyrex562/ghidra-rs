
basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> * __cdecl
std::__1::to_string(basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>
                    *__return_storage_ptr__,ulong param_1)

{
  char *pcVar1;
  ulonglong uVar2;
  uchar *puVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  uchar local_33 [11];
  
  pcVar1 = __itoa::__base_10_u32((char *)local_33,param_1);
  uVar4 = (longlong)pcVar1 - (longlong)local_33;
  if (0xfffffffffffffff6 < uVar4) {
                    /* WARNING: Subroutine does not return */
    basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::__throw_length_error
              ();
  }
  if (uVar4 < 0x17) {
    (__return_storage_ptr__->field0_0x0).__padding1_917_ =
         (__compressed_pair_padding<std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::__rep,1>
          )((char)uVar4 * '\x02');
    puVar3 = (uchar *)((longlong)&(__return_storage_ptr__->field0_0x0).__rep_ + 1);
  }
  else {
    uVar2 = (uVar4 & 0xfffffffffffffff8) + 8;
    uVar5 = 0x1a;
    if (uVar2 != 0x18) {
      uVar5 = uVar2;
    }
    puVar3 = operator_new(uVar5);
    *(ulonglong *)&(__return_storage_ptr__->field0_0x0).__rep_ = uVar5 | 1;
    *(ulonglong *)((longlong)&(__return_storage_ptr__->field0_0x0).__rep_ + 8) = uVar4;
    *(uchar **)((longlong)&(__return_storage_ptr__->field0_0x0).__rep_ + 0x10) = puVar3;
  }
  memcpyFast(puVar3,local_33,uVar4);
  puVar3[uVar4] = '\0';
  return __return_storage_ptr__;
}

