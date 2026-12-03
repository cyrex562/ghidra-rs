
i64 __absvdi2(i64 a)

{
  uint uVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  
  uVar3 = (uint)((ulonglong)a >> 0x20);
                    /* Unresolved local var: i64 x@[???]
                       Unresolved local var: u64 N@[???] */
  uVar4 = (int)uVar3 >> 0x1f;
  uVar1 = (uint)a ^ uVar4;
  iVar2 = uVar1 - uVar4;
  uVar4 = (uVar3 ^ uVar4) - (uVar4 + (uVar1 < uVar4));
  if (uVar4 < 0x80000000) {
    return CONCAT44(uVar4,iVar2);
  }
  software_udf(0xfdee,0x5d338);
  return CONCAT44(uVar4,iVar2);
}

