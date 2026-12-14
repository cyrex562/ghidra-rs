
i64 __muldi3(i64 a,i64 b)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  
  uVar5 = (uint)b;
  uVar2 = (uint)a;
                    /* Unresolved local var: compiler_rt.HalveInt(i64,false) x@[???]
                       Unresolved local var: compiler_rt.HalveInt(i64,false) y@[???]
                       Unresolved local var: compiler_rt.HalveInt(i64,false) r@[???] */
                    /* Unresolved local var: compiler_rt.HalveInt(i64,false) r@[???]
                       Unresolved local var: u32 lower_mask@[???]
                       Unresolved local var: u32 t@[???] */
  uVar1 = (uVar5 & 0xffff) * (uVar2 & 0xffff);
  uVar4 = (uVar1 >> 0x10) + (uVar5 & 0xffff) * (uVar2 >> 0x10);
  uVar3 = (uVar4 & 0xffff) + (uVar5 >> 0x10) * (uVar2 & 0xffff);
  return CONCAT44((int)((ulonglong)b >> 0x20) * uVar2 + (int)((ulonglong)a >> 0x20) * uVar5 +
                  (uVar5 >> 0x10) * (uVar2 >> 0x10) + (uVar4 >> 0x10) + (uVar3 >> 0x10),
                  uVar1 & 0xffff | uVar3 * 0x10000);
}

