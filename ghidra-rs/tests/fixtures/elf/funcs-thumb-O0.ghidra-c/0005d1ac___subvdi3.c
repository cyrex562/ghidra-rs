
i64 __subvdi3(i64 a,i64 b)

{
  int iVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  
  uVar4 = (uint)((ulonglong)b >> 0x20);
                    /* Unresolved local var: i64 sum@[???] */
  uVar2 = (uint)((ulonglong)a >> 0x20);
  iVar1 = (uint)a - (uint)b;
  uVar3 = uVar2 - (uVar4 + ((uint)a < (uint)b));
  if (((uVar3 ^ uVar2) & (uVar4 ^ uVar2)) < 0x80000000) {
    return CONCAT44(uVar3,iVar1);
  }
  software_udf(0xfdee,0x5d1d4);
  return CONCAT44(uVar3,iVar1);
}

