
compiler_rt_f80__struct_2_Abi *
__ceilx(compiler_rt_f80__struct_2_Abi *__return_storage_ptr__,compiler_rt_f80__struct_2_Abi *x)

{
  compiler_rt_comparef_Order cVar1;
  compiler_rt_f80__struct_2_Abi *pcVar2;
  compiler_rt_f80__struct_2_Abi *a;
  compiler_rt_f80__struct_2_Abi *in__r5;
  compiler_rt_f80__struct_2_Abi *in__r6;
  u16 in__r7;
  byte in_cr0;
  byte in_cr1;
  byte in_cr2;
  byte bVar3;
  byte in_cr3;
  byte unaff_cr4;
  byte in_cr5;
  byte in_cr6;
  byte in_cr7;
  compiler_rt_f80__struct_2_Abi *local_e8;
  compiler_rt_f80__struct_2_Abi *local_e4;
  u16 local_e0;
  compiler_rt_f80__struct_2_Abi *local_d8;
  compiler_rt_f80__struct_2_Abi *local_d4;
  u16 local_d0;
  byte local_c9;
  compiler_rt_f80__struct_2_Abi *local_c8;
  compiler_rt_f80__struct_2_Abi *local_c4;
  compiler_rt_f80__struct_2_Abi *local_b8 [3];
  byte local_ab;
  compiler_rt_f80__struct_2_Abi *local_a8 [3];
  byte local_9b;
  compiler_rt_f80__struct_2_Abi *local_98;
  compiler_rt_f80__struct_2_Abi *local_94;
  compiler_rt_f80__struct_2_Abi *local_88 [3];
  byte local_7b;
  compiler_rt_f80__struct_2_Abi *local_78 [3];
  byte local_6b;
  uint local_44;
  
                    /* Unresolved local var: u80 e@[???] */
  local_44 = (uint)(in_cr0 & 0xf) << 0x1c | (uint)(in_cr1 & 0xf) << 0x18 |
             (uint)(in_cr2 & 0xf) << 0x14 | (uint)(in_cr3 & 0xf) << 0x10 |
             (uint)(unaff_cr4 & 0xf) << 0xc | (uint)(in_cr5 & 0xf) << 8 | (uint)(in_cr6 & 0xf) << 4
             | (uint)(in_cr7 & 0xf);
  pcVar2 = __return_storage_ptr__;
  if ((in__r7 & 0x7fff) < 0x403e) {
    a = in__r6;
    cVar1 = __cmpxf2(in__r5,in__r6);
    pcVar2 = (compiler_rt_f80__struct_2_Abi *)0x0;
    if (cVar1 != eq) {
      bVar3 = (-1 < (short)in__r7) << 2;
      if (-1 < (short)in__r7) {
        __addxf3((compiler_rt_f80__struct_2_Abi *)local_a8,a,in__r5);
        __subxf3((compiler_rt_f80__struct_2_Abi *)local_b8,
                 (compiler_rt_f80__struct_2_Abi *)(uint)local_9b,local_a8[0]);
        __subxf3((compiler_rt_f80__struct_2_Abi *)&local_c8,
                 (compiler_rt_f80__struct_2_Abi *)(uint)local_ab,local_b8[0]);
      }
      else {
        __subxf3((compiler_rt_f80__struct_2_Abi *)local_78,a,in__r5);
        __addxf3((compiler_rt_f80__struct_2_Abi *)local_88,
                 (compiler_rt_f80__struct_2_Abi *)(uint)local_6b,local_78[0]);
        __subxf3((compiler_rt_f80__struct_2_Abi *)&local_98,
                 (compiler_rt_f80__struct_2_Abi *)(uint)local_7b,local_88[0]);
        local_c8 = local_98;
        local_c4 = local_94;
      }
      if ((in__r7 & 0x7fff) < 0x3fff) {
        pcVar2 = (compiler_rt_f80__struct_2_Abi *)~(int)(short)in__r7;
        in__r7 = 0x3fff;
        if (!(bool)(bVar3 >> 2 & 1)) {
          in__r7 = 0x8000;
        }
        in__r5 = (compiler_rt_f80__struct_2_Abi *)((uint)pcVar2 & 0x80000000);
        in__r6 = (compiler_rt_f80__struct_2_Abi *)0x0;
      }
      else {
        cVar1 = __cmpxf2(local_c8,local_c4);
        pcVar2 = __addxf3((compiler_rt_f80__struct_2_Abi *)&local_d8,local_c4,in__r5);
        in__r6 = local_d4;
        in__r5 = local_d8;
        in__r7 = local_d0;
        if (cVar1 < eq) {
          pcVar2 = __addxf3((compiler_rt_f80__struct_2_Abi *)&local_e8,
                            (compiler_rt_f80__struct_2_Abi *)(uint)local_c9,local_d8);
          in__r6 = local_e4;
          in__r5 = local_e8;
          in__r7 = local_e0;
        }
      }
    }
  }
  *(compiler_rt_f80__struct_2_Abi **)((int)&__return_storage_ptr__->mantissa + 4) = in__r6;
  *(compiler_rt_f80__struct_2_Abi **)&__return_storage_ptr__->mantissa = in__r5;
  __return_storage_ptr__->exponent = in__r7;
  return pcVar2;
}

