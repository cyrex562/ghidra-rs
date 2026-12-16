
compiler_rt_f80__struct_2_Abi *
__floorx(compiler_rt_f80__struct_2_Abi *__return_storage_ptr__,compiler_rt_f80__struct_2_Abi *x)

{
  compiler_rt_comparef_Order cVar1;
  compiler_rt_f80__struct_2_Abi *pcVar2;
  compiler_rt_f80__struct_2_Abi *a;
  compiler_rt_f80__struct_2_Abi *in__r5;
  compiler_rt_f80__struct_2_Abi *in__r6;
  ushort in__r7;
  compiler_rt_f80__struct_2_Abi *pcVar3;
  byte in_cr0;
  byte in_cr1;
  byte in_cr2;
  byte bVar4;
  byte in_cr3;
  byte unaff_cr4;
  byte in_cr5;
  byte in_cr6;
  byte in_cr7;
  compiler_rt_f80__struct_2_Abi *local_e8;
  compiler_rt_f80__struct_2_Abi *local_e4;
  ushort local_e0;
  compiler_rt_f80__struct_2_Abi *local_d8;
  compiler_rt_f80__struct_2_Abi *local_d4;
  ushort local_d0;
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
  pcVar3 = (compiler_rt_f80__struct_2_Abi *)(int)(short)in__r7;
  if ((in__r7 & 0x7fff) < 0x403e) {
    a = in__r6;
    cVar1 = __cmpxf2(in__r5,in__r6);
    pcVar2 = (compiler_rt_f80__struct_2_Abi *)0x0;
    if (cVar1 != eq) {
      bVar4 = (-1 < (short)in__r7) << 2;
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
        in__r6 = (compiler_rt_f80__struct_2_Abi *)0x0;
        pcVar2 = (compiler_rt_f80__struct_2_Abi *)0x0;
        if (!(bool)(bVar4 >> 2 & 1)) {
          pcVar2 = (compiler_rt_f80__struct_2_Abi *)0xffffbfff;
        }
        in__r5 = (compiler_rt_f80__struct_2_Abi *)((int)(short)in__r7 & 0x80000000);
        pcVar3 = pcVar2;
      }
      else {
        cVar1 = __gexf2(local_c8,local_c4);
        pcVar2 = __addxf3((compiler_rt_f80__struct_2_Abi *)&local_d8,local_c4,in__r5);
        pcVar3 = (compiler_rt_f80__struct_2_Abi *)(uint)local_d0;
        in__r6 = local_d4;
        in__r5 = local_d8;
        if (eq < cVar1) {
          pcVar2 = __subxf3((compiler_rt_f80__struct_2_Abi *)&local_e8,
                            (compiler_rt_f80__struct_2_Abi *)(uint)local_c9,local_d8);
          pcVar3 = (compiler_rt_f80__struct_2_Abi *)(uint)local_e0;
          in__r6 = local_e4;
          in__r5 = local_e8;
        }
      }
    }
  }
  *(compiler_rt_f80__struct_2_Abi **)((int)&__return_storage_ptr__->mantissa + 4) = in__r6;
  *(compiler_rt_f80__struct_2_Abi **)&__return_storage_ptr__->mantissa = in__r5;
  __return_storage_ptr__->exponent = (u16)pcVar3;
  return pcVar2;
}

