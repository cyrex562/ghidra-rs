
basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> * __cdecl
std::__1::to_string(basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>
                    *__return_storage_ptr__,ulong64 param_1)

{
  uchar *puVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  uint uVar4;
  int iVar5;
  ulonglong uVar6;
  uchar local_48 [32];
  
  if (param_1 >> 0x20 == 0) {
    puVar1 = (uchar *)__itoa::__base_10_u32((char *)local_48,(uint)param_1);
  }
  else {
    if (param_1 >> 10 < 0x9502f9) {
      puVar1 = local_48;
    }
    else {
      puVar1 = (uchar *)__itoa::__base_10_u32((char *)local_48,(uint)(param_1 / 10000000000));
      param_1 = param_1 % 10000000000;
    }
    *(undefined2 *)puVar1 =
         *(undefined2 *)
          (
          "00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899"
          + (param_1 / 100000000) * 2);
    uVar3 = param_1 % 100000000;
    *(undefined2 *)(puVar1 + 2) =
         *(undefined2 *)
          (
          "00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899"
          + (uVar3 / 1000000) * 2);
    uVar4 = (int)uVar3 + (int)(uVar3 / 1000000) * -1000000;
    uVar3 = (ulonglong)uVar4 * 0x68db9;
    *(undefined2 *)(puVar1 + 4) =
         *(undefined2 *)
          (
          "00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899"
          + (uVar3 >> 0x20) * 2);
    iVar5 = uVar4 + (int)(uVar3 >> 0x20) * -10000;
    uVar4 = (uint)(iVar5 * 0x147b) >> 0x13;
    *(undefined2 *)(puVar1 + 6) =
         *(undefined2 *)
          (
          "00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899"
          + (ulonglong)uVar4 * 2);
    *(undefined2 *)(puVar1 + 8) =
         *(undefined2 *)
          (
          "00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899"
          + (ulonglong)(iVar5 + uVar4 * -100 & 0xffff) * 2);
    puVar1 = puVar1 + 10;
  }
  uVar3 = (longlong)puVar1 - (longlong)local_48;
  if (0xfffffffffffffff6 < uVar3) {
                    /* WARNING: Subroutine does not return */
    basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::__throw_length_error
              ();
  }
  if (uVar3 < 0x17) {
    (__return_storage_ptr__->field0_0x0).__padding1_917_ =
         (__compressed_pair_padding<std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::__rep,1>
          )((char)uVar3 * '\x02');
    puVar1 = (uchar *)((longlong)&(__return_storage_ptr__->field0_0x0).__rep_ + 1);
  }
  else {
    uVar2 = (uVar3 & 0xfffffffffffffff8) + 8;
    uVar6 = 0x1a;
    if (uVar2 != 0x18) {
      uVar6 = uVar2;
    }
    puVar1 = operator_new(uVar6);
    *(ulonglong *)&(__return_storage_ptr__->field0_0x0).__rep_ = uVar6 | 1;
    *(ulonglong *)((longlong)&(__return_storage_ptr__->field0_0x0).__rep_ + 8) = uVar3;
    *(uchar **)((longlong)&(__return_storage_ptr__->field0_0x0).__rep_ + 0x10) = puVar1;
  }
  memcpyFast(puVar1,local_48,uVar3);
  puVar1[uVar3] = '\0';
  return __return_storage_ptr__;
}

