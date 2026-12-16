
i64 __divmoddi4(i64 a,i64 b,i64 *rem)

{
  uint uVar1;
  uint uVar2;
  int iVar3;
  undefined4 uVar4;
  ulonglong in_r4;
  ulonglong uVar5;
  int iVar6;
  uint in__r5;
  ulonglong uVar7;
  uint in__r6;
  int *in__r7;
  undefined4 unaff__r25;
  ulonglong uVar8;
  u64 uVar9;
  u64 in_stack_ffffffd8;
  undefined4 in_stack_ffffffe0;
  
                    /* Unresolved local var: i64 d@[???] */
                    /* Unresolved local var: u64 sign@[???]
                       Unresolved local var: i64 abs_a@[???]
                       Unresolved local var: i64 abs_b@[???]
                       Unresolved local var: u64 res@[???] */
  uVar1 = (int)rem >> 0x1f;
  uVar7 = (ulonglong)(int)uVar1;
  uVar2 = (int)(in__r5 ^ (uint)rem) >> 0x1f;
  uVar8 = (ulonglong)(int)uVar2;
  uVar4 = (undefined4)((in_r4 ^ uVar7) - uVar7 >> 0x20);
  uVar9 = __udivmoddi4(in_stack_ffffffd8,CONCAT44(in_stack_ffffffe0,unaff__r25),
                       (__u64)(((uint)rem ^ uVar1) - (uVar1 + ((in_r4 ^ uVar7) < uVar7))));
  uVar7 = CONCAT44(uVar4,(int)uVar9) ^ uVar8;
  uVar5 = uVar7 - uVar8;
  iVar3 = ((uint)(uVar9 >> 0x20) ^ uVar2) - (uVar2 + (uVar7 < uVar8));
  iVar6 = (int)uVar5;
  in__r7[1] = (int)in_r4 - (int)((longlong)iVar6 * (longlong)(int)in__r6);
  *in__r7 = (int)rem -
            ((int)((uVar5 & 0xffffffff) * (ulonglong)in__r6 >> 0x20) + iVar6 * in__r5 +
             iVar3 * in__r6 + (uint)(in_r4 < (ulonglong)((longlong)iVar6 * (longlong)(int)in__r6)));
  return CONCAT44(iVar3,iVar6);
}

