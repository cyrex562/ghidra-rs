
compiler_rt_f128__struct_0_Abi__struct_1 *
__powitf2(compiler_rt_f128__struct_0_Abi__struct_1 *__return_storage_ptr__,i32 b)

{
  compiler_rt_f128__struct_0_Abi__struct_1 *__return_storage_ptr___00;
  ulonglong uVar1;
  undefined8 in_r5;
  uint in__r7;
  undefined4 *puVar2;
  uint uVar3;
  undefined8 uVar4;
  undefined4 uVar5;
  undefined8 uVar6;
  undefined4 uVar7;
  undefined8 uVar8;
  undefined4 auStack_40 [2];
  undefined4 local_38 [14];
  
  uVar1 = (ulonglong)(uint)b;
  uVar4 = 0;
  uVar6 = 0;
  __return_storage_ptr___00 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fff0000;
  uVar8 = 0;
  uVar3 = in__r7;
                    /* Unresolved local var: i32 x_b@[???]
                       Unresolved local var: f128 r@[???]
                       Unresolved local var: f128 x_a@[???] */
  while( true ) {
    if ((uVar3 & 1) != 0) {
      __return_storage_ptr___00 =
           __multf3(__return_storage_ptr___00,(compiler_rt_f128__struct_0_Abi__struct_1 *)uVar8,
                    (compiler_rt_f128__struct_0_Abi__struct_1 *)uVar4);
    }
    uVar7 = (undefined4)uVar6;
    uVar5 = (undefined4)uVar4;
    if (uVar3 + 1 < 3) break;
    uVar3 = ((int)uVar3 >> 1) + (uint)((int)uVar3 < 0 && (uVar3 & 1) != 0);
    __return_storage_ptr__ =
         __multf3(__return_storage_ptr__,(compiler_rt_f128__struct_0_Abi__struct_1 *)uVar1,
                  (compiler_rt_f128__struct_0_Abi__struct_1 *)in_r5);
  }
  if ((int)in__r7 < 0) {
    uVar5 = 0;
    uVar7 = 0;
    __return_storage_ptr___00 =
         __divtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fff0000,
                  (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                  (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0);
    puVar2 = auStack_40;
  }
  else {
    puVar2 = local_38;
  }
  *puVar2 = uVar5;
  puVar2[1] = uVar7;
  return __return_storage_ptr___00;
}

