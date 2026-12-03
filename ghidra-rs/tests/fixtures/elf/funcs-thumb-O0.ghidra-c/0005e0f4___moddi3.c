
i64 __moddi3(i64 a,i64 b)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint local_18;
  uint local_14;
  
  uVar6 = (uint)((ulonglong)b >> 0x20);
                    /* Unresolved local var: u64 r@[???]
                       Unresolved local var: i64 abs_a@[???]
                       Unresolved local var: i64 abs_b@[???] */
  uVar4 = (uint)((ulonglong)a >> 0x20);
  uVar1 = (int)uVar4 >> 0x1f;
  uVar3 = (uint)a ^ uVar1;
  uVar2 = (int)uVar6 >> 0x1f;
  uVar5 = (uint)b ^ uVar2;
  __udivmoddi4(CONCAT44((uVar4 ^ uVar1) - (uVar1 + (uVar3 < uVar1)),uVar3 - uVar1),
               CONCAT44((uVar6 ^ uVar2) - (uVar2 + (uVar5 < uVar2)),uVar5 - uVar2),(__u64)&local_18)
  ;
  return CONCAT44((local_14 ^ uVar1) - (uVar1 + ((local_18 ^ uVar1) < uVar1)),
                  (local_18 ^ uVar1) - uVar1);
}

