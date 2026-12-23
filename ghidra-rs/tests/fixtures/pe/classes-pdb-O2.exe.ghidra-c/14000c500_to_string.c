
basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> * __cdecl
std::__1::to_string(basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>
                    *__return_storage_ptr__,long64 param_1)

{
  longlong lVar1;
  uchar *puVar2;
  uchar *puVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  uint uVar6;
  int iVar7;
  ulonglong uVar8;
  uchar local_48;
  uchar auStack_47 [19];
  uchar local_34 [12];
  
  puVar2 = local_34;
  if (param_1 < 0) {
    puVar3 = auStack_47;
    local_48 = '-';
    param_1 = -param_1;
  }
  else {
    puVar3 = &local_48;
  }
  if ((longlong)puVar2 - (longlong)puVar3 < 0x14) {
    lVar1 = 0x3f;
    if ((param_1 | 1U) != 0) {
      for (; (param_1 | 1U) >> lVar1 == 0; lVar1 = lVar1 + -1) {
      }
    }
    uVar6 = (int)lVar1 * 0x4d1 + 0x4d1U >> 0xc;
    if ((longlong)puVar2 - (longlong)puVar3 <
        (longlong)(ulonglong)((uVar6 - ((ulonglong)param_1 < __itoa::__pow10_64[uVar6])) + 1))
    goto LAB_14000c665;
  }
  if ((ulonglong)param_1 >> 0x20 == 0) {
    puVar2 = (uchar *)__itoa::__base_10_u32((char *)puVar3,(uint)param_1);
  }
  else {
    if (0x9502f8 < (ulonglong)param_1 >> 10) {
      puVar3 = (uchar *)__itoa::__base_10_u32
                                  ((char *)puVar3,(uint)((ulonglong)param_1 / 10000000000));
      param_1 = (ulonglong)param_1 % 10000000000;
    }
    *(undefined2 *)puVar3 =
         *(undefined2 *)
          (
          "00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899"
          + ((ulonglong)param_1 / 100000000) * 2);
    uVar5 = (ulonglong)param_1 % 100000000;
    *(undefined2 *)(puVar3 + 2) =
         *(undefined2 *)
          (
          "00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899"
          + (uVar5 / 1000000) * 2);
    uVar6 = (int)uVar5 + (int)(uVar5 / 1000000) * -1000000;
    uVar5 = (ulonglong)uVar6 * 0x68db9;
    *(undefined2 *)(puVar3 + 4) =
         *(undefined2 *)
          (
          "00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899"
          + (uVar5 >> 0x20) * 2);
    iVar7 = uVar6 + (int)(uVar5 >> 0x20) * -10000;
    uVar6 = (uint)(iVar7 * 0x147b) >> 0x13;
    *(undefined2 *)(puVar3 + 6) =
         *(undefined2 *)
          (
          "00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899"
          + (ulonglong)uVar6 * 2);
    *(undefined2 *)(puVar3 + 8) =
         *(undefined2 *)
          (
          "00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899"
          + (ulonglong)(iVar7 + uVar6 * -100 & 0xffff) * 2);
    puVar2 = puVar3 + 10;
  }
LAB_14000c665:
  uVar5 = (longlong)puVar2 - (longlong)&local_48;
  if (0xfffffffffffffff6 < uVar5) {
                    /* WARNING: Subroutine does not return */
    basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::__throw_length_error
              ();
  }
  if (uVar5 < 0x17) {
    (__return_storage_ptr__->field0_0x0).__padding1_917_ =
         (__compressed_pair_padding<std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::__rep,1>
          )((char)uVar5 * '\x02');
    puVar2 = (uchar *)((longlong)&(__return_storage_ptr__->field0_0x0).__rep_ + 1);
  }
  else {
    uVar4 = (uVar5 & 0xfffffffffffffff8) + 8;
    uVar8 = 0x1a;
    if (uVar4 != 0x18) {
      uVar8 = uVar4;
    }
    puVar2 = operator_new(uVar8);
    *(ulonglong *)&(__return_storage_ptr__->field0_0x0).__rep_ = uVar8 | 1;
    *(ulonglong *)((longlong)&(__return_storage_ptr__->field0_0x0).__rep_ + 8) = uVar5;
    *(uchar **)((longlong)&(__return_storage_ptr__->field0_0x0).__rep_ + 0x10) = puVar2;
  }
  memcpyFast(puVar2,&local_48,uVar5);
  puVar2[uVar5] = '\0';
  return __return_storage_ptr__;
}

