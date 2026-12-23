
basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> * __cdecl
std::__1::to_string(basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>
                    *__return_storage_ptr__,long param_1)

{
  int iVar1;
  uchar *puVar2;
  ulonglong uVar3;
  uchar *puVar4;
  ulonglong uVar5;
  uint uVar6;
  ulonglong uVar7;
  uchar local_33;
  uchar local_32 [10];
  
  puVar2 = local_32 + 10;
  if (param_1 < 0) {
    puVar4 = local_32;
    local_33 = '-';
    param_1 = -param_1;
  }
  else {
    puVar4 = &local_33;
  }
  if ((longlong)(local_32 + (10 - (longlong)puVar4)) < 10) {
    iVar1 = 0x1f;
    if ((param_1 | 1U) != 0) {
      for (; (param_1 | 1U) >> iVar1 == 0; iVar1 = iVar1 + -1) {
      }
    }
    uVar6 = iVar1 * 0x4d1 + 0x4d1U >> 0xc;
    if ((longlong)(local_32 + (10 - (longlong)puVar4)) <
        (longlong)(ulonglong)((uVar6 - ((uint)param_1 < __itoa::__pow10_32[uVar6])) + 1))
    goto LAB_14000c483;
  }
  puVar2 = (uchar *)__itoa::__base_10_u32((char *)puVar4,param_1);
LAB_14000c483:
  uVar5 = (longlong)puVar2 - (longlong)&local_33;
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
    uVar3 = (uVar5 & 0xfffffffffffffff8) + 8;
    uVar7 = 0x1a;
    if (uVar3 != 0x18) {
      uVar7 = uVar3;
    }
    puVar2 = operator_new(uVar7);
    *(ulonglong *)&(__return_storage_ptr__->field0_0x0).__rep_ = uVar7 | 1;
    *(ulonglong *)((longlong)&(__return_storage_ptr__->field0_0x0).__rep_ + 8) = uVar5;
    *(uchar **)((longlong)&(__return_storage_ptr__->field0_0x0).__rep_ + 0x10) = puVar2;
  }
  memcpyFast(puVar2,&local_33,uVar5);
  puVar2[uVar5] = '\0';
  return __return_storage_ptr__;
}

