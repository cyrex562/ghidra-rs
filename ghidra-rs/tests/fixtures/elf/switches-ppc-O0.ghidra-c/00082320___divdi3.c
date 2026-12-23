
i64 __divdi3(i64 a,i64 b)

{
  uint uVar1;
  uint in__r3;
  undefined4 uVar2;
  ulonglong in_r4;
  uint in__r5;
  ulonglong uVar3;
  undefined4 unaff__r30;
  ulonglong uVar4;
  undefined4 unaff__r31;
  undefined4 in_LR;
  u64 uVar5;
  undefined4 in_stack_00000000;
  
                    /* Unresolved local var: u64 sign@[???]
                       Unresolved local var: i64 abs_a@[???]
                       Unresolved local var: i64 abs_b@[???]
                       Unresolved local var: u64 res@[???] */
  uVar1 = (int)in__r3 >> 0x1f;
  uVar3 = (ulonglong)(int)uVar1;
  uVar4 = (ulonglong)((int)(in__r5 ^ in__r3) >> 0x1f);
  uVar2 = (undefined4)((in_r4 ^ uVar3) - uVar3 >> 0x20);
  uVar5 = __udivmoddi4(CONCAT44(unaff__r30,unaff__r31),CONCAT44(in_stack_00000000,in_LR),
                       (__u64)((in__r3 ^ uVar1) - (uVar1 + ((in_r4 ^ uVar3) < uVar3))));
  uVar3 = CONCAT44(uVar2,(int)uVar5) ^ uVar4;
  return CONCAT44((int)((uVar5 >> 0x20 ^ uVar4) - (uVar4 + (uVar3 < uVar4))),(int)(uVar3 - uVar4));
}

