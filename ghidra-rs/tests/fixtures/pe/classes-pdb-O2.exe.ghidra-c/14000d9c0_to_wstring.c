
basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> * __cdecl
std::__1::to_wstring
          (basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>
           *__return_storage_ptr__,double param_1)

{
  wchar_t *pwVar1;
  uint uVar2;
  undefined8 uVar3;
  undefined8 uVar4;
  basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>_u_0
  local_60 [2];
  
  local_60[0]._16_8_ = operator_new(0x30);
  local_60[0]._0_8_ = 0x19;
  local_60[0]._8_8_ = 0x14;
  *(undefined8 *)local_60[0]._16_8_ = 0;
  pwVar1 = (wchar_t *)(local_60[0]._16_8_ + 8);
  pwVar1[0] = L'\0';
  pwVar1[1] = L'\0';
  pwVar1[2] = L'\0';
  pwVar1[3] = L'\0';
  pwVar1 = (wchar_t *)(local_60[0]._16_8_ + 0x10);
  pwVar1[0] = L'\0';
  pwVar1[1] = L'\0';
  pwVar1[2] = L'\0';
  pwVar1[3] = L'\0';
  pwVar1 = (wchar_t *)(local_60[0]._16_8_ + 0x18);
  pwVar1[0] = L'\0';
  pwVar1[1] = L'\0';
  pwVar1[2] = L'\0';
  pwVar1[3] = L'\0';
  pwVar1 = (wchar_t *)(local_60[0]._16_8_ + 0x1a);
  pwVar1[0] = L'\0';
  pwVar1[1] = L'\0';
  pwVar1[2] = L'\0';
  pwVar1[3] = L'\0';
  pwVar1 = (wchar_t *)(local_60[0]._16_8_ + 0x22);
  pwVar1[0] = L'\0';
  pwVar1[1] = L'\0';
  pwVar1[2] = L'\0';
  pwVar1[3] = L'\0';
  basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::resize
            ((basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> *)
             &local_60[0].__padding1_917_,0x17,L'\0');
  if ((local_60[0]._0_8_ & 1) == 0) {
    uVar4._1_7_ = 0;
    uVar4._0_1_ = (byte)local_60[0].__padding1_917_ >> 1;
  }
  else {
    uVar4 = local_60[0]._8_8_;
  }
  do {
    uVar3 = (longlong)&local_60[0].__rep_ + 2;
    if (((byte)local_60[0].__padding1_917_ & 1) != 0) {
      uVar3 = local_60[0]._16_8_;
    }
    uVar2 = swprintf((wchar_t *)uVar3,uVar4 + 1,L"%f");
    if ((int)uVar2 < 0) {
      uVar3 = uVar4 * 2 + 1;
    }
    else {
      uVar3._4_4_ = 0;
      uVar3._0_4_ = uVar2;
      if ((ulonglong)uVar3 <= (ulonglong)uVar4) {
        basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::resize
                  ((basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>
                    *)&local_60[0].__padding1_917_,uVar3,L'\0');
        *(undefined8 *)((longlong)&(__return_storage_ptr__->field0_0x0).__rep_ + 0x10) =
             local_60[0]._16_8_;
        *(undefined8 *)&(__return_storage_ptr__->field0_0x0).__padding1_917_ = local_60[0]._0_8_;
        *(undefined8 *)((longlong)&(__return_storage_ptr__->field0_0x0).__rep_ + 8) =
             local_60[0]._8_8_;
        return __return_storage_ptr__;
      }
    }
    basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::resize
              ((basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> *
               )&local_60[0].__padding1_917_,uVar3,L'\0');
    uVar4 = uVar3;
  } while( true );
}

