
i64 __muldi3(i64 a,i64 b)

{
  int in__r3;
  uint in__r4;
  ulonglong uVar1;
  ulonglong uVar2;
  int in__r5;
  ulonglong uVar3;
  uint in__r6;
  
                    /* Unresolved local var: compiler_rt.HalveInt(i64,false) x@[???]
                       Unresolved local var: compiler_rt.HalveInt(i64,false) y@[???]
                       Unresolved local var: compiler_rt.HalveInt(i64,false) r@[???]
                       Unresolved local var: u32 lower_mask@[???]
                       Unresolved local var: u32 t@[???] */
  uVar3 = (longlong)(int)(in__r6 & 0xffff) * (longlong)(int)(in__r4 & 0xffff);
  uVar1 = (uVar3 >> 0x10) + (longlong)(int)(in__r6 & 0xffff) * (longlong)(int)(in__r4 >> 0x10);
  uVar2 = (uVar1 & 0xffff) + (longlong)(int)(in__r6 >> 0x10) * (longlong)(int)(in__r4 & 0xffff);
  return CONCAT44((int)((longlong)in__r5 * (longlong)(int)in__r4 +
                        (longlong)in__r3 * (longlong)(int)in__r6 +
                        (longlong)(int)(in__r6 >> 0x10) * (longlong)(int)(in__r4 >> 0x10) +
                        ((uVar1 & 0xffffffff) >> 0x10) + ((uVar2 & 0xffffffff) >> 0x10)),
                  (int)((uVar2 & 0xffff) << 0x10 | uVar3 & 0xffffffff0000ffff));
}

