
/* WARNING: Unknown calling convention */

f64 trunc(f64 x)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  
                    /* Unresolved local var: u64 u@[???]
                       Unresolved local var: u64 m@[???]
                       Unresolved local var: i32 e@[???] */
  uVar1 = (uint)((ulonglong)x >> 0x20);
  uVar3 = (uVar1 & 0x7fffffff) >> 0x14;
  if (0x432 < uVar3) {
    return x;
  }
  uVar2 = uVar3 - 0x3f3;
  if (uVar3 < 0x3ff) {
    uVar2 = 1;
  }
  uVar4 = 0xffffffff;
  uVar5 = uVar2 - 0x20;
  uVar3 = 0xffffffff >> (uVar2 & 0xff);
  if (-1 < (int)uVar5) {
    uVar3 = 0;
  }
  if (-1 < (int)uVar5) {
    uVar4 = 0xffffffff >> (uVar5 & 0xff);
  }
  if ((uVar4 & SUB84(x,0)) != 0 || (uVar3 & uVar1) != 0) {
    x = (f64)CONCAT44(uVar1 & ~uVar3,SUB84(x,0) & ~uVar4);
  }
  return x;
}

