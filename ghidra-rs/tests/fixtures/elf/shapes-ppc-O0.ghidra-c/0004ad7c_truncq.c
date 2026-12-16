
compiler_rt_f128__struct_0_Abi__struct_1 *
truncq(compiler_rt_f128__struct_0_Abi__struct_1 *__return_storage_ptr__,
      compiler_rt_f128__struct_0_Abi__struct_1 *x)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  int iVar5;
  compiler_rt_f128__struct_0_Abi__struct_1 *in__r5;
  uint in__r6;
  ulonglong uVar6;
  ulonglong uVar7;
  uint uVar8;
  uint local_50 [20];
  
                    /* Unresolved local var: i32 e@[???]
                       Unresolved local var: u128 m@[???] */
  uVar7 = (ulonglong)((uint)__return_storage_ptr__ >> 0x10) & 0x7fff;
  if (uVar7 < 0x406f) {
    uVar6 = 1;
    if (0x3ffe < uVar7) {
      uVar6 = uVar7 - 0x3fef;
    }
    iVar5 = -((uint)((uVar6 & 0xffffffff) >> 3) & 0xc);
    uVar4 = (uint)uVar6 & 0x1f;
    uVar8 = 0x20 - uVar4;
    uVar1 = *(uint *)((int)local_50 + iVar5 + 8);
    uVar2 = *(uint *)((int)local_50 + iVar5 + 4);
    uVar3 = *(uint *)((int)local_50 + iVar5) >> uVar4;
    if ((((uVar1 << (uVar8 & 0x3f) | *(uint *)((int)local_50 + iVar5 + 0xc) >> uVar4) & in__r6) != 0
        || ((*(uint *)((int)local_50 + iVar5) << (uVar8 & 0x3f) | uVar2 >> uVar4) & (uint)x) != 0)
        || (((uVar2 << (uVar8 & 0x3f) | uVar1 >> uVar4) & (uint)in__r5) != 0 ||
           (uVar3 & (uint)__return_storage_ptr__) != 0)) {
      __addtf3(__return_storage_ptr__,x,in__r5);
      __return_storage_ptr__ =
           (compiler_rt_f128__struct_0_Abi__struct_1 *)
           ((uint)__return_storage_ptr__ & (uVar3 ^ 0xffffffff));
    }
  }
  return __return_storage_ptr__;
}

