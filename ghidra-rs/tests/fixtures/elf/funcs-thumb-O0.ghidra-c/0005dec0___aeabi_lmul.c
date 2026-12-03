
i64 __aeabi_lmul(i64 a,i64 b)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  
  uVar3 = (uint)b;
  uVar1 = (uint)a;
                    /* Unresolved local var: compiler_rt.HalveInt(i64,false) x@[???]
                       Unresolved local var: compiler_rt.HalveInt(i64,false) y@[???]
                       Unresolved local var: compiler_rt.HalveInt(i64,false) r@[???] */
                    /* Unresolved local var: compiler_rt.HalveInt(i64,false) r@[???]
                       Unresolved local var: u32 lower_mask@[???]
                       Unresolved local var: u32 t@[???] */
  uVar5 = (uVar3 & 0xffff) * (uVar1 & 0xffff);
  uVar2 = (uVar3 & 0xffff) * (uVar1 >> 0x10) + (uVar5 >> 0x10);
  uVar4 = (uVar3 >> 0x10) * (uVar1 & 0xffff) + (uVar2 & 0xffff);
  return CONCAT44((uVar3 >> 0x10) * (uVar1 >> 0x10) +
                  (int)((ulonglong)b >> 0x20) * uVar1 + (int)((ulonglong)a >> 0x20) * uVar3 +
                  (uVar2 >> 0x10) + (uVar4 >> 0x10),(uVar5 & 0xffff) + uVar4 * 0x10000);
}

