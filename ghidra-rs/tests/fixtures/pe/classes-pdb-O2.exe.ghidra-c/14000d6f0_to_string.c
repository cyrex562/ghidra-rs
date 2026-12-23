
basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> * __cdecl
std::__1::to_string(basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>
                    *__return_storage_ptr__,float16 *param_1)

{
  undefined8 uVar1;
  uint uVar2;
  undefined8 uVar3;
  undefined8 uVar4;
  undefined8 uVar5;
  undefined8 uVar6;
  basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>_u_0 local_58;
  
  local_58._0_8_ = 0;
  local_58._8_8_ = 0;
  local_58._16_8_ = (char *)0x0;
  basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::append
            ((basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *)
             &local_58.__padding1_917_,0x16,'\0');
  if ((local_58._0_8_ & 1) == 0) {
    uVar3._1_7_ = 0;
    uVar3._0_1_ = (byte)local_58.__padding1_917_ >> 1;
  }
  else {
    uVar3 = local_58._8_8_;
  }
  uVar1 = (longlong)&local_58.__rep_ + 1;
  do {
    uVar4 = uVar1;
    if (((byte)local_58.__padding1_917_ & 1) != 0) {
      uVar4 = local_58._16_8_;
    }
    uVar2 = snprintf((char *)uVar4,uVar3 + 1,"%Lf");
    if ((int)uVar2 < 0) {
      uVar4 = uVar3 * 2 + 1;
    }
    else {
      uVar4._4_4_ = 0;
      uVar4._0_4_ = uVar2;
      if ((ulonglong)uVar4 <= (ulonglong)uVar3) {
        if ((local_58._0_8_ & 1) == 0) {
          uVar6._1_7_ = 0;
          uVar6._0_1_ = (byte)local_58.__padding1_917_ >> 1;
        }
        else {
          uVar6 = local_58._8_8_;
        }
        if ((ulonglong)uVar4 < (ulonglong)uVar6 || uVar4 - uVar6 == 0) {
          if ((local_58._0_8_ & 1) == 0) {
            local_58.__padding1_917_ =
                 (__compressed_pair_padding<std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::__rep,1>
                  )((char)uVar2 * '\x02');
            *(char *)(uVar1 + uVar4) = '\0';
          }
          else {
            *(char *)(local_58._16_8_ + uVar4) = '\0';
            local_58._8_8_ = uVar4;
          }
        }
        else {
          basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::append
                    ((basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *)
                     &local_58.__padding1_917_,uVar4 - uVar6,'\0');
        }
        *(undefined8 *)((longlong)&(__return_storage_ptr__->field0_0x0).__rep_ + 0x10) =
             local_58._16_8_;
        (__return_storage_ptr__->field0_0x0).__padding1_917_ = local_58.__padding1_917_;
        *(undefined4 *)((longlong)&(__return_storage_ptr__->field0_0x0).__rep_ + 1) = local_58._1_4_
        ;
        *(undefined2 *)((longlong)&(__return_storage_ptr__->field0_0x0).__rep_ + 5) = local_58._5_2_
        ;
        *(undefined1 *)((longlong)&(__return_storage_ptr__->field0_0x0).__rep_ + 7) = local_58._7_1_
        ;
        *(undefined8 *)((longlong)&(__return_storage_ptr__->field0_0x0).__rep_ + 8) = local_58._8_8_
        ;
        return __return_storage_ptr__;
      }
    }
    if ((local_58._0_8_ & 1) == 0) {
      uVar5._1_7_ = 0;
      uVar5._0_1_ = (byte)local_58.__padding1_917_ >> 1;
    }
    else {
      uVar5 = local_58._8_8_;
    }
    if ((ulonglong)uVar4 < (ulonglong)uVar5 || uVar4 - uVar5 == 0) {
      if ((local_58._0_8_ & 1) == 0) {
        local_58.__padding1_917_ =
             (__compressed_pair_padding<std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::__rep,1>
              )((char)uVar4 * '\x02');
        uVar3 = uVar1;
      }
      else {
        uVar3 = local_58._16_8_;
        local_58._8_8_ = uVar4;
      }
      *(char *)(uVar3 + uVar4) = '\0';
    }
    else {
      basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::append
                ((basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *)
                 &local_58.__padding1_917_,uVar4 - uVar5,'\0');
    }
    uVar3 = uVar4;
  } while( true );
}

