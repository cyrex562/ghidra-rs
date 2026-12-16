
/* WARNING: Unknown calling convention */

f64 trunc(f64 x)

{
  uint in__r4;
  uint uVar1;
  uint uVar2;
  uint local_10;
  uint uStack_c;
  
                    /* Unresolved local var: u64 u@[???]
                       Unresolved local var: i32 e@[???]
                       Unresolved local var: u64 m@[???] */
  local_10 = (uint)((ulonglong)x >> 0x20);
  uVar2 = local_10 >> 0x14 & 0x7ff;
  if (uVar2 < 0x433) {
    uStack_c = SUB84(x,0);
    uVar1 = 1;
    if (0x3fe < uVar2) {
      uVar1 = uVar2 - 0x3f3;
    }
    uVar2 = 0xffffffff >> (uVar1 & 0x3f);
    uVar1 = uVar2 | -1 << (0x20 - uVar1 & 0x3f) | 0xffffffffU >> (uVar1 - 0x20 & 0x3f);
    in__r4 = uStack_c;
    if ((uVar1 & uStack_c) != 0 || (uVar2 & local_10) != 0) {
      local_10 = uStack_c & ~uVar1;
    }
  }
  return (f64)CONCAT44(local_10,in__r4);
}

