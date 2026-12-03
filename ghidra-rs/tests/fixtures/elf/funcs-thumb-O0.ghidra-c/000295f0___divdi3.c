
i64 __divdi3(i64 a,i64 b)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  u64 uVar7;
  
  uVar6 = (uint)((ulonglong)b >> 0x20);
                    /* Unresolved local var: i64 abs_a@[???]
                       Unresolved local var: i64 abs_b@[???]
                       Unresolved local var: u64 res@[???] */
  uVar4 = (uint)((ulonglong)a >> 0x20);
  uVar1 = (int)uVar4 >> 0x1f;
  uVar2 = (uint)a ^ uVar1;
  uVar3 = (int)uVar6 >> 0x1f;
  uVar5 = (uint)b ^ uVar3;
  uVar7 = __udivmoddi4(CONCAT44((uVar4 ^ uVar1) - (uVar1 + (uVar2 < uVar1)),uVar2 - uVar1),
                       CONCAT44((uVar6 ^ uVar3) - (uVar3 + (uVar5 < uVar3)),uVar5 - uVar3),
                       (__u64)0x0);
  uVar1 = (int)(uVar6 ^ uVar4) >> 0x1f;
  uVar3 = (uint)uVar7 ^ uVar1;
  return CONCAT44(((uint)(uVar7 >> 0x20) ^ uVar1) - (uVar1 + (uVar3 < uVar1)),uVar3 - uVar1);
}

