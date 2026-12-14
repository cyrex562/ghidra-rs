
i64 __divdi3(i64 a,i64 b)

{
  uint uVar1;
  uint uVar2;
  int iVar3;
  int iVar4;
  uint uVar5;
  int iVar6;
  uint uVar7;
  u64 uVar8;
  
  uVar2 = (uint)((ulonglong)b >> 0x20);
  iVar6 = (int)b;
                    /* Unresolved local var: i64 abs_a@[???]
                       Unresolved local var: i64 abs_b@[???]
                       Unresolved local var: u64 res@[???]
                       Unresolved local var: u64 sign@[???] */
  uVar1 = (uint)((ulonglong)a >> 0x20);
  iVar3 = (int)a;
  iVar4 = iVar3;
  if (a < 0) {
    iVar4 = -iVar3;
  }
  uVar5 = uVar1;
  if (a < 0) {
    uVar5 = -(uVar1 + (iVar3 != 0));
  }
  iVar3 = iVar6;
  if (b < 0) {
    iVar3 = -iVar6;
  }
  uVar7 = uVar2;
  if (b < 0) {
    uVar7 = -(uVar2 + (iVar6 != 0));
  }
  uVar8 = __udivmoddi4(CONCAT44(uVar5,iVar4),CONCAT44(uVar7,iVar3),(__u64)0x0);
  uVar1 = (int)(uVar2 ^ uVar1) >> 0x1f;
  uVar2 = (uint)uVar8 ^ uVar1;
  return CONCAT44((((uint)(uVar8 >> 0x20) ^ uVar1) - uVar1) - (uint)(uVar2 < uVar1),uVar2 - uVar1);
}

